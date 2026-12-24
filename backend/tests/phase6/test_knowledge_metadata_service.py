"""Task 6.4-S1 — Generation lifecycle, claim fencing, recovery, and atomic activation tests."""

from __future__ import annotations

import ast
import asyncio
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
from typing import Any
from urllib.parse import quote, unquote, urlsplit, urlunsplit
from uuid import UUID, uuid4

import asyncpg
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

from app.knowledge.config import (
    compute_chunk_policy_fingerprint,
    compute_index_config_fingerprint,
    compute_knowledge_policy_fingerprint,
    compute_redaction_policy_fingerprint,
    default_knowledge_policy_config,
    normalize_and_screen_source_text,
)
from app.knowledge.contracts import (
    CorpusGenerationState,
    EvidenceAuthorityTier,
    KnowledgeChunkContract,
    KnowledgeDocumentRevisionContract,
    KnowledgeSourceContract,
    KnowledgeSourceType,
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
from app.knowledge.repository import (
    SOURCE_ELIGIBILITY_RECEIPT_SCHEMA,
    KnowledgeClaimLostError,
    KnowledgeContractValidationError,
    KnowledgeFailureCode,
    KnowledgeLifecycleError,
    KnowledgeManifestConflictError,
    KnowledgeProvenanceError,
    KnowledgeSourceDeletedError,
    PersistChunkInput,
    PersistDisposition,
    PersistDocumentRevisionInput,
    PersistSourceInput,
)
from app.knowledge.service import (
    GENERATION_TRANSITION_MATRIX,
    VERIFICATION_RECEIPT_SCHEMA,
    ActivateGenerationInput,
    FailGenerationInput,
    GenerationFailureReason,
    GenerationTransitionOp,
    GenerationVerificationProof,
    GenerationVerificationRequest,
    KnowledgeMetadataService,
    RecoverGenerationsInput,
    RetireGenerationInput,
    StageGenerationInput,
    VerifyGenerationInput,
    build_corpus_eligibility_receipt,
    compute_verified_chunk_ids_sha256,
    validate_corpus_eligibility_receipt,
    validate_verification_receipt,
)

BACKEND_DIR = Path(__file__).resolve().parents[2]
SERVICE_MODULE_PATH = BACKEND_DIR / "app" / "knowledge" / "service.py"
TENANT_A = UUID("11111111-1111-4111-8111-111111111111")
TENANT_B = UUID("22222222-2222-4222-8222-222222222222")
SYNTHETIC_ARTIFACT_SHA = "a" * 64


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _fmt_utc_z(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _make_source_receipt(
    *,
    contract: KnowledgeDocumentRevisionContract,
    kp_fp: str,
    reviewed_at: datetime,
    available_at: datetime,
    valid_from: datetime | None = None,
    valid_until: datetime | None = None,
) -> tuple[bytes, str]:
    payload = {
        "schema_version": SOURCE_ELIGIBILITY_RECEIPT_SCHEMA,
        "tenant_id": str(contract.tenant_id),
        "source_id": str(contract.source_id),
        "document_revision_id": str(contract.document_revision_id),
        "source_revision": contract.source_revision,
        "content_sha256": contract.content_sha256,
        "knowledge_policy_fingerprint": kp_fp,
        "redaction_policy_fingerprint": contract.redaction_policy_fingerprint,
        "created_at_utc": _fmt_utc_z(contract.created_at),
        "reviewed_at_utc": _fmt_utc_z(reviewed_at),
        "available_at_utc": _fmt_utc_z(available_at),
        "resolved_at_utc": None,
        "valid_from_utc": None if valid_from is None else _fmt_utc_z(valid_from),
        "valid_until_utc": None if valid_until is None else _fmt_utc_z(valid_until),
        "evidence_authority": EvidenceAuthorityTier.TIER_2_HISTORICAL_ANALOGY.value,
        "eligibility_evidence_sha256": "e" * 64,
    }
    raw = json.dumps(
        payload,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return raw, _sha256_hex(raw)


class _FixtureVerificationPort:
    """Test-only metadata fixture issuer (proves no live Milvus/vector adapter in 6.4)."""

    def __init__(
        self,
        *,
        db_clock_fn: Any,
        tamper_field: tuple[str, Any] | None = None,
        raise_exc: Exception | None = None,
        on_call: Any = None,
    ) -> None:
        self._db_clock_fn = db_clock_fn
        self._tamper_field = tamper_field
        self._raise_exc = raise_exc
        self._on_call = on_call
        self.calls = 0

    async def verify_generation(
        self, request: GenerationVerificationRequest
    ) -> GenerationVerificationProof:
        self.calls += 1
        if self._on_call is not None:
            await self._on_call(request)
        if self._raise_exc is not None:
            raise self._raise_exc
        now = await self._db_clock_fn()
        verified_at = max(request.claimed_at, now)
        if verified_at >= request.claim_expires_at:
            verified_at = request.claimed_at
        payload: dict[str, Any] = {
            "schema_version": VERIFICATION_RECEIPT_SCHEMA,
            "tenant_id": str(request.tenant_id),
            "corpus_generation_id": str(request.corpus_generation_id),
            "activation_epoch": request.activation_epoch,
            "claim_token": str(request.claim_token),
            "attempt_count": request.attempt_count,
            "manifest_fingerprint": request.manifest_fingerprint,
            "knowledge_policy_fingerprint": request.knowledge_policy_fingerprint,
            "embedding_model_id": request.embedding_model_id,
            "embedding_revision": request.embedding_revision,
            "embedding_artifact_sha256": request.embedding_artifact_sha256,
            "embedding_dimension": request.embedding_dimension,
            "index_config_fingerprint": request.index_config_fingerprint,
            "verified_chunk_count": request.eligible_chunk_count,
            "verified_chunk_ids_sha256": compute_verified_chunk_ids_sha256(
                request.eligible_chunk_ids
            ),
            "verified_at_utc": _fmt_utc_z(verified_at),
            "verification_evidence_sha256": "c" * 64,
        }
        if self._tamper_field is not None:
            payload[self._tamper_field[0]] = self._tamper_field[1]
        raw = json.dumps(
            payload,
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
        return GenerationVerificationProof(
            receipt_bytes=raw,
            receipt_sha256=_sha256_hex(raw),
            verified_at=verified_at,
            verified_chunk_count=request.eligible_chunk_count,
        )


# ============================================================================
# UNIT TESTS: TRANSITION MATRIX, BOUNDARY HYGIENE, RECEIPT & PROOF CONTROLS
# ============================================================================


def test_generation_transition_matrix_matches_frozen_d1_r1_and_boundary_hygiene() -> (
    None
):
    """Verify 13 exact transitions and zero live Milvus/provider/HTTP imports in service.py."""
    assert len(GENERATION_TRANSITION_MATRIX) == 13
    expected_edges = [
        ("STAGE", None, "STAGING"),
        ("RECLAIM_STAGING", "STAGING", "STAGING"),
        ("RECLAIM_VERIFYING", "VERIFYING", "VERIFYING"),
        ("VERIFY_INITIAL", "STAGING", "VERIFYING"),
        ("VERIFY_REFRESH", "VERIFYING", "VERIFYING"),
        ("ACTIVATE", "VERIFYING", "ACTIVE"),
        ("SUPERSEDE", "ACTIVE", "SUPERSEDED"),
        ("RETIRE_ACTIVE", "ACTIVE", "RETIRED"),
        ("RETIRE_SUPERSEDED", "SUPERSEDED", "RETIRED"),
        ("FAIL_LIVE", "STAGING", "FAILED"),
        ("EXHAUST_EXPIRED", "STAGING", "FAILED"),
        ("FAIL_LIVE", "VERIFYING", "FAILED"),
        ("EXHAUST_EXPIRED", "VERIFYING", "FAILED"),
    ]
    actual_edges = [
        (
            r.op.value,
            None if r.from_state is None else r.from_state.value,
            r.to_state.value,
        )
        for r in GENERATION_TRANSITION_MATRIX
    ]
    assert actual_edges == expected_edges

    # AST boundary hygiene: zero vector DB, LLM SDK, HTTP, FastAPI, or raw asyncpg imports
    tree = ast.parse(SERVICE_MODULE_PATH.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
    for forbidden in (
        "pymilvus",
        "milvus",
        "anthropic",
        "openai",
        "google",
        "httpx",
        "requests",
        "fastapi",
        "langgraph",
        "asyncpg",
    ):
        assert not any(
            m == forbidden or m.startswith(forbidden + ".") for m in imported
        ), forbidden


def test_f27_f33_verification_receipt_and_eligibility_receipt_unit_controls() -> None:
    """Every mutated verification proof field rejects with UNVERIFIED_GENERATION."""
    policy = default_knowledge_policy_config()
    kp_fp = compute_knowledge_policy_fingerprint(policy)
    idx_fp = compute_index_config_fingerprint(policy)
    t0 = datetime(2026, 12, 23, 20, 0, 0, tzinfo=timezone.utc)
    exp = t0 + timedelta(seconds=60)
    db_now = t0 + timedelta(seconds=5)
    gid = uuid4()
    tok = uuid4()
    c1 = UUID("00000000-0000-4000-8000-000000000001")
    chunks = (c1,)
    manifest_fp = "b" * 64

    def _make_proof(overrides: dict[str, Any] | None = None) -> tuple[bytes, str]:
        p: dict[str, Any] = {
            "schema_version": VERIFICATION_RECEIPT_SCHEMA,
            "tenant_id": str(TENANT_A),
            "corpus_generation_id": str(gid),
            "activation_epoch": 1,
            "claim_token": str(tok),
            "attempt_count": 1,
            "manifest_fingerprint": manifest_fp,
            "knowledge_policy_fingerprint": kp_fp,
            "embedding_model_id": policy.embedding.model_id,
            "embedding_revision": policy.embedding.revision,
            "embedding_artifact_sha256": SYNTHETIC_ARTIFACT_SHA,
            "embedding_dimension": policy.embedding.dimension,
            "index_config_fingerprint": idx_fp,
            "verified_chunk_count": 1,
            "verified_chunk_ids_sha256": compute_verified_chunk_ids_sha256(chunks),
            "verified_at_utc": _fmt_utc_z(db_now),
            "verification_evidence_sha256": "1" * 64,
        }
        if overrides:
            p.update(overrides)
        raw = json.dumps(
            p,
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
        return raw, _sha256_hex(raw)

    raw_ok, sha_ok = _make_proof()
    validate_verification_receipt(
        receipt_bytes=raw_ok,
        receipt_sha256=sha_ok,
        verified_at=db_now,
        verified_chunk_count=1,
        tenant_id=TENANT_A,
        corpus_generation_id=gid,
        activation_epoch=1,
        claim_token=tok,
        attempt_count=1,
        manifest_fingerprint=manifest_fp,
        knowledge_policy_fingerprint=kp_fp,
        embedding_model_id=policy.embedding.model_id,
        embedding_revision=policy.embedding.revision,
        embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
        embedding_dimension=policy.embedding.dimension,
        index_config_fingerprint=idx_fp,
        eligible_chunk_ids=chunks,
        claimed_at=t0,
        claim_expires_at=exp,
        db_now=db_now,
    )

    # F33: Each field mutation individually rejects with UNVERIFIED_GENERATION
    for mutation in (
        {"claim_token": str(uuid4())},
        {"attempt_count": 2},
        {"verified_chunk_ids_sha256": "0" * 64},
        {"verified_chunk_count": 0},
        {"knowledge_policy_fingerprint": "0" * 64},
        {"embedding_model_id": "other/model"},
        {"index_config_fingerprint": "0" * 64},
        {"manifest_fingerprint": "0" * 64},
        {"verification_evidence_sha256": "NOT_HEX"},
        {"verified_at_utc": _fmt_utc_z(t0 - timedelta(seconds=1))},
    ):
        raw_bad, sha_bad = _make_proof(mutation)
        with pytest.raises(KnowledgeLifecycleError) as exc:
            validate_verification_receipt(
                receipt_bytes=raw_bad,
                receipt_sha256=sha_bad,
                verified_at=db_now,
                verified_chunk_count=1,
                tenant_id=TENANT_A,
                corpus_generation_id=gid,
                activation_epoch=1,
                claim_token=tok,
                attempt_count=1,
                manifest_fingerprint=manifest_fp,
                knowledge_policy_fingerprint=kp_fp,
                embedding_model_id=policy.embedding.model_id,
                embedding_revision=policy.embedding.revision,
                embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                embedding_dimension=policy.embedding.dimension,
                index_config_fingerprint=idx_fp,
                eligible_chunk_ids=chunks,
                claimed_at=t0,
                claim_expires_at=exp,
                db_now=db_now,
            )
        assert exc.value.code == KnowledgeFailureCode.UNVERIFIED_GENERATION

    # Mismatched eligibility receipt pair length rejects MANIFEST_CONFLICT
    with pytest.raises(KnowledgeManifestConflictError):
        build_corpus_eligibility_receipt(
            tenant_id=TENANT_A,
            ingestion_job_id=uuid4(),
            eligible_document_revision_ids=(c1,),
            source_eligibility_receipt_sha256s=(),
            manifest_fingerprint=manifest_fp,
            knowledge_policy_fingerprint=kp_fp,
            eligibility_cutoff=t0,
            eligibility_evidence_sha256="e" * 64,
        )

    # BLK-S1-02: Corpus eligibility receipt positive + negative controls
    job_id = uuid4()
    src_sha = "f" * 64
    corp_raw, corp_sha = build_corpus_eligibility_receipt(
        tenant_id=TENANT_A,
        ingestion_job_id=job_id,
        eligible_document_revision_ids=(c1,),
        source_eligibility_receipt_sha256s=(src_sha,),
        manifest_fingerprint=manifest_fp,
        knowledge_policy_fingerprint=kp_fp,
        eligibility_cutoff=t0,
        eligibility_evidence_sha256="e" * 64,
    )
    parsed_corp = validate_corpus_eligibility_receipt(
        receipt_bytes=corp_raw,
        receipt_sha256=corp_sha,
        tenant_id=TENANT_A,
        ingestion_job_id=job_id,
        eligible_document_revision_ids=(c1,),
        source_eligibility_receipt_sha256s=(src_sha,),
        manifest_fingerprint=manifest_fp,
        knowledge_policy_fingerprint=kp_fp,
        eligibility_cutoff=t0,
    )
    assert parsed_corp["eligibility_evidence_sha256"] == "e" * 64

    # Empty {} JSON object with matching sha256 MUST reject PROVENANCE_INVALID
    empty_obj = b"{}"
    with pytest.raises(KnowledgeProvenanceError):
        validate_corpus_eligibility_receipt(
            receipt_bytes=empty_obj,
            receipt_sha256=_sha256_hex(empty_obj),
            tenant_id=TENANT_A,
            ingestion_job_id=job_id,
            eligible_document_revision_ids=(c1,),
            source_eligibility_receipt_sha256s=(src_sha,),
            manifest_fingerprint=manifest_fp,
            knowledge_policy_fingerprint=kp_fp,
            eligibility_cutoff=t0,
        )

    # Mutated corpus eligibility receipt fields each reject PROVENANCE_INVALID
    base_corp = json.loads(corp_raw.decode("utf-8"))
    for mutation in (
        {"tenant_id": str(TENANT_B)},
        {"ingestion_job_id": str(uuid4())},
        {"eligible_document_revision_ids": []},
        {"source_eligibility_receipt_sha256s": ["0" * 64]},
        {"manifest_fingerprint": "0" * 64},
        {"knowledge_policy_fingerprint": "0" * 64},
        {"eligibility_cutoff_utc": _fmt_utc_z(t0 + timedelta(seconds=1))},
        {"eligibility_evidence_sha256": "NOT_HEX"},
        {"schema_version": "phase6-kb-corpus-eligibility/9.9"},
    ):
        mutated = dict(base_corp)
        mutated.update(mutation)
        mut_raw = json.dumps(
            mutated,
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
        with pytest.raises(KnowledgeProvenanceError):
            validate_corpus_eligibility_receipt(
                receipt_bytes=mut_raw,
                receipt_sha256=_sha256_hex(mut_raw),
                tenant_id=TENANT_A,
                ingestion_job_id=job_id,
                eligible_document_revision_ids=(c1,),
                source_eligibility_receipt_sha256s=(src_sha,),
                manifest_fingerprint=manifest_fp,
                knowledge_policy_fingerprint=kp_fp,
                eligibility_cutoff=t0,
            )


@pytest.mark.asyncio
async def test_service_pre_io_input_validation_and_missing_verification_port() -> None:
    svc = KnowledgeMetadataService(
        session_factory=lambda: (_ for _ in ()).throw(AssertionError("no DB expected")),
        verification_port=None,
    )
    with pytest.raises(KnowledgeLifecycleError) as exc_port:
        await svc.verify_and_record_generation(
            tenant_id=TENANT_A,
            corpus_generation_id=uuid4(),
            expected_claim_token=uuid4(),
            expected_state_revision=0,
        )
    assert exc_port.value.code == KnowledgeFailureCode.UNVERIFIED_GENERATION

    # Unsorted doc UUIDs -> MANIFEST_CONFLICT pre-DB
    u_hi = UUID("ffffffff-ffff-4fff-8fff-ffffffffffff")
    u_lo = UUID("00000000-0000-4000-8000-000000000001")
    with pytest.raises(KnowledgeManifestConflictError):
        await svc.stage_generation(
            tenant_id=TENANT_A,
            request=StageGenerationInput(
                ingestion_job_id=uuid4(),
                eligible_document_revision_ids=(u_hi, u_lo),
                eligible_chunk_ids=(u_lo,),
                embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                eligibility_cutoff=datetime.now(timezone.utc),
                eligibility_evidence_sha256="e" * 64,
                claimed_by="worker-1",
            ),
        )

    # Out-of-range lease_seconds -> INVALID_CONTRACT pre-DB
    with pytest.raises(KnowledgeContractValidationError):
        await svc.stage_generation(
            tenant_id=TENANT_A,
            request=StageGenerationInput(
                ingestion_job_id=uuid4(),
                eligible_document_revision_ids=(),
                eligible_chunk_ids=(),
                embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                eligibility_cutoff=datetime.now(timezone.utc),
                eligibility_evidence_sha256="e" * 64,
                claimed_by="worker-1",
                lease_seconds=0,
            ),
        )


# ============================================================================
# LIVE POSTGRESQL 16.15 LIFECYCLE, RECOVERY & ATOMIC ACTIVATION TESTS
# ============================================================================


def _resolve_admin_dsn() -> str:
    env_dsn = os.environ.get("M1_POSTGRES_ADMIN_DSN")
    if env_dsn:
        return env_dsn.replace("postgresql+asyncpg://", "postgresql://")
    env_file = BACKEND_DIR / ".env"
    if env_file.exists():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line.startswith("DATABASE_URL="):
                raw = line.split("=", 1)[1].strip().strip('"').strip("'")
                return raw.replace("postgresql+asyncpg://", "postgresql://")
    return "postgresql://postgres:postgres@localhost:5432/postgres"


def _make_dsn(
    base: str,
    db: str,
    *,
    alembic: bool = False,
    username: str | None = None,
    password: str | None = None,
) -> str:
    parsed = urlsplit(base)
    user = username if username is not None else unquote(parsed.username or "")
    pwd = password if password is not None else unquote(parsed.password or "")
    auth = f"{quote(user, safe='')}:{quote(pwd, safe='')}"
    host = parsed.hostname or "localhost"
    return urlunsplit(
        (
            "postgresql+asyncpg" if alembic else "postgresql",
            f"{auth}@{host}:{parsed.port or 5432}",
            f"/{db}",
            parsed.query,
            "",
        )
    )


def _ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


async def _provision_pg16_with_runtime_role() -> dict[str, Any]:
    base_dsn = _resolve_admin_dsn()
    suffix = secrets.token_hex(6)
    db_name = f"aegisops_s1_svc_{suffix}"
    role_name = f"aegisops_s1_rt_{suffix}"
    role_pwd = secrets.token_urlsafe(18)

    maint = await asyncpg.connect(base_dsn, timeout=10)
    await maint.execute(f"CREATE DATABASE {_ident(db_name)} TEMPLATE template0")
    await maint.execute(
        f"CREATE ROLE {_ident(role_name)} LOGIN PASSWORD '{role_pwd}' "
        "NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS"
    )
    await maint.execute(
        f"GRANT CONNECT ON DATABASE {_ident(db_name)} TO {_ident(role_name)}"
    )

    env = os.environ.copy()
    env["DATABASE_URL"] = _make_dsn(base_dsn, db_name, alembic=True)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = await asyncio.to_thread(
        subprocess.run,
        [sys.executable, "-B", "-m", "alembic", "upgrade", "head"],
        cwd=BACKEND_DIR,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr

    admin_conn = await asyncpg.connect(_make_dsn(base_dsn, db_name), timeout=10)
    try:
        r = _ident(role_name)
        await admin_conn.execute(f"GRANT USAGE ON SCHEMA public TO {r}")
        await admin_conn.execute(f"GRANT SELECT ON public.tenants TO {r}")
        await admin_conn.execute(
            f"GRANT SELECT, INSERT ON public.kb_sources, public.kb_document_revisions, "
            f"public.kb_chunks, public.kb_corpus_generations, public.kb_generation_chunks TO {r}"
        )
        await admin_conn.execute(
            f"GRANT UPDATE (is_deleted, deleted_at, updated_at) ON public.kb_sources TO {r}"
        )
        await admin_conn.execute(
            f"GRANT UPDATE (state, state_revision, attempt_count, claim_token, claimed_by, "
            f"claimed_at, claim_expires_at, verified_at, verified_chunk_count, "
            f"verification_receipt_bytes, verification_receipt_sha256, activated_at, "
            f"failed_at, failure_code, updated_at) ON public.kb_corpus_generations TO {r}"
        )
        await admin_conn.execute(
            f"GRANT EXECUTE ON FUNCTION public.guard_kb_source_change(), "
            f"public.guard_kb_document_revision_change(), public.guard_kb_chunk_change(), "
            f"public.guard_kb_generation_change(), public.guard_kb_generation_chunk_change(), "
            f"public.guard_kb_supersession_commit() TO {r}"
        )
        plan_id = await admin_conn.fetchval("SELECT id FROM public.plans LIMIT 1")
        now = datetime.now(timezone.utc)
        if plan_id is None:
            plan_id = uuid4()
            await admin_conn.execute(
                "INSERT INTO public.plans (id, name, slug, max_seats, created_at, updated_at) "
                "VALUES ($1, 'S1 Plan', 's1-plan', 10, $2, $2)",
                plan_id,
                now,
            )
        for tid, name, slug in (
            (TENANT_A, "S1 Tenant A", f"s1-ta-{suffix}"),
            (TENANT_B, "S1 Tenant B", f"s1-tb-{suffix}"),
        ):
            await admin_conn.execute(
                "INSERT INTO public.tenants (id, name, slug, plan_id, created_at, updated_at) "
                "VALUES ($1, $2, $3, $4, $5, $5)",
                tid,
                name,
                slug,
                plan_id,
                now,
            )
    finally:
        await admin_conn.close()

    return {
        "maint": maint,
        "db_name": db_name,
        "role_name": role_name,
        "admin_dsn": _make_dsn(base_dsn, db_name),
        "runtime_async_dsn": _make_dsn(
            base_dsn, db_name, alembic=True, username=role_name, password=role_pwd
        ),
    }


async def _teardown_pg16(ctx: dict[str, Any]) -> None:
    maint = ctx["maint"]
    db_name = ctx["db_name"]
    role_name = ctx["role_name"]
    try:
        await maint.execute(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()",
            db_name,
        )
        await maint.execute(f"DROP DATABASE IF EXISTS {_ident(db_name)}")
        await maint.execute(f"DROP ROLE IF EXISTS {_ident(role_name)}")
        assert not await maint.fetchval(
            "SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname = $1)", db_name
        )
        assert not await maint.fetchval(
            "SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname = $1)", role_name
        )
    finally:
        await maint.close()


async def _wait_until_pg_clock_reaches(engine: Any, target: datetime) -> None:
    """Poll PostgreSQL clock_timestamp() until >= target (controlled expiry, zero blind sleep)."""
    for _ in range(120):
        async with engine.connect() as conn:
            now = (
                await conn.execute(text("SELECT pg_catalog.clock_timestamp()"))
            ).scalar_one()
        if now.astimezone(timezone.utc) >= target:
            return
        await asyncio.sleep(0.05)
    raise AssertionError("PostgreSQL clock did not reach target expiry in time")


async def _seed_source_doc_chunk(
    svc: KnowledgeMetadataService, *, tenant_id: UUID, key: str
) -> dict[str, Any]:
    policy = svc.policy
    kp_fp = compute_knowledge_policy_fingerprint(policy)
    red_fp = compute_redaction_policy_fingerprint(policy)
    chk_fp = compute_chunk_policy_fingerprint(policy)
    tok_rev = policy.chunking.tokenizer_revision
    emb_rev = policy.embedding.revision
    t0 = datetime.now(timezone.utc) - timedelta(minutes=5)

    raw_src = f"Caf\u00e9 \U0001f680 note {key}.\r\n  Pool stable."
    disp, _, canonical = normalize_and_screen_source_text(raw_src, policy)
    assert str(disp) == "ACCEPT_CANONICAL_TEXT" and canonical is not None
    raw_bytes = canonical.encode("utf-8")

    sid = derive_knowledge_source_id(
        tenant_id, KnowledgeSourceType.REVIEWED_RUNBOOK, key
    )
    src_c = KnowledgeSourceContract(
        schema_version="phase6-knowledge-source/1.0",
        source_id=sid,
        tenant_id=tenant_id,
        source_type=KnowledgeSourceType.REVIEWED_RUNBOOK,
        canonical_source_key=key,
        title=f"Runbook {key}",
        is_deleted=False,
        deleted_at=None,
        created_at=t0,
        updated_at=t0,
    )
    csha = compute_content_sha256(raw_bytes)
    did = derive_document_revision_id(sid, "rev-1", csha, red_fp)
    doc_c = KnowledgeDocumentRevisionContract(
        schema_version="phase6-knowledge-document-revision/1.0",
        document_revision_id=did,
        tenant_id=tenant_id,
        source_id=sid,
        source_revision="rev-1",
        content_sha256=csha,
        redaction_policy_fingerprint=red_fp,
        byte_length=len(raw_bytes),
        tokenizer_revision=tok_rev,
        created_at=t0,
    )
    vf = t0 - timedelta(days=1)
    vu = t0 + timedelta(days=30)
    rb, rs = _make_source_receipt(
        contract=doc_c,
        kp_fp=kp_fp,
        reviewed_at=t0,
        available_at=t0,
        valid_from=vf,
        valid_until=vu,
    )
    cs = canonical.index("Pool")
    ce = len(canonical)
    ct = canonical[cs:ce]
    c_sha = compute_chunk_text_sha256(ct)
    cid = derive_chunk_id(did, chk_fp, 0, cs, ce, c_sha)
    chk_c = KnowledgeChunkContract(
        schema_version="phase6-knowledge-chunk/1.0",
        chunk_id=cid,
        tenant_id=tenant_id,
        source_id=sid,
        document_revision_id=did,
        chunk_policy_fingerprint=chk_fp,
        chunk_index=0,
        char_start=cs,
        char_end=ce,
        section_path="pool/recovery",
        token_count=3,
        tokenizer_revision=tok_rev,
        embedding_revision=emb_rev,
        chunk_text=ct,
        chunk_text_sha256=c_sha,
    )

    await svc.admit_source(
        tenant_id=tenant_id, request=PersistSourceInput(contract=src_c)
    )
    await svc.admit_document_revision(
        tenant_id=tenant_id,
        request=PersistDocumentRevisionInput(
            contract=doc_c,
            sanitized_content_bytes=raw_bytes,
            raw_source_sha256=compute_content_sha256(raw_src),
            knowledge_policy_fingerprint=kp_fp,
            reviewed_at=t0,
            available_at=t0,
            valid_from=vf,
            valid_until=vu,
            eligibility_receipt_bytes=rb,
            eligibility_receipt_sha256=rs,
        ),
    )
    await svc.admit_chunk(
        tenant_id=tenant_id, request=PersistChunkInput(contract=chk_c)
    )
    return {"source_id": sid, "doc_id": did, "chunk_id": cid, "t0": t0}


@pytest.mark.integration
@pytest.mark.asyncio
async def test_s1_live_pg16_lifecycle_fencing_recovery_atomic_activation_and_rollback() -> (
    None
):
    """Comprehensive live PG16 S1 suite covering F24-F26, F31-F42, F44, and F46."""
    ctx = await _provision_pg16_with_runtime_role()
    engine = create_async_engine(ctx["runtime_async_dsn"], future=True)

    async def _db_now() -> datetime:
        async with engine.connect() as conn:
            val = (
                await conn.execute(text("SELECT pg_catalog.clock_timestamp()"))
            ).scalar_one()
        return val.astimezone(timezone.utc)

    # Track open session transactions to PROVE verification port is NEVER called inside a DB tx!
    open_tx_count = 0

    class _TrackedAsyncSession(AsyncSession):
        def begin(self, *args: Any, **kwargs: Any) -> Any:
            tx_cm = super().begin(*args, **kwargs)

            class _Wrap:
                async def __aenter__(self_inner: Any) -> Any:
                    nonlocal open_tx_count
                    open_tx_count += 1
                    return await tx_cm.__aenter__()

                async def __aexit__(self_inner: Any, *exc_info: Any) -> Any:
                    nonlocal open_tx_count
                    try:
                        return await tx_cm.__aexit__(*exc_info)
                    finally:
                        open_tx_count -= 1

            return _Wrap()

    def _session_factory() -> AsyncSession:
        return _TrackedAsyncSession(engine, expire_on_commit=False)

    tx_during_verify: list[int] = []

    async def _assert_no_open_tx(_req: GenerationVerificationRequest) -> None:
        tx_during_verify.append(open_tx_count)
        assert (
            open_tx_count == 0
        ), "External verification must NEVER run inside a DB transaction!"

    port = _FixtureVerificationPort(db_clock_fn=_db_now, on_call=_assert_no_open_tx)
    svc = KnowledgeMetadataService(_session_factory, verification_port=port)

    try:
        seeded = await _seed_source_doc_chunk(
            svc, tenant_id=TENANT_A, key="runbooks/s1-a"
        )
        cutoff = await _db_now()

        # 1. F24 & F25 & F31: Stage epoch 1, invisible to active retrieval, idempotent replay & conflict
        job1 = uuid4()
        stage_req1 = StageGenerationInput(
            ingestion_job_id=job1,
            eligible_document_revision_ids=(seeded["doc_id"],),
            eligible_chunk_ids=(seeded["chunk_id"],),
            embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
            eligibility_cutoff=cutoff,
            eligibility_evidence_sha256="e" * 64,
            claimed_by="worker-1",
            lease_seconds=60,
        )
        st1 = await svc.stage_generation(tenant_id=TENANT_A, request=stage_req1)
        assert st1.disposition == PersistDisposition.CREATED
        assert st1.generation.contract.activation_epoch == 1
        assert st1.generation.contract.state == CorpusGenerationState.STAGING
        assert st1.generation.state_revision == 0
        assert st1.generation.attempt_count == 1
        assert (
            await svc.get_active_generation(tenant_id=TENANT_A) is None
        )  # F31: invisible!

        # F25: Exact job replay returns identical generation without allocating epoch 2
        st1_rep = await svc.stage_generation(tenant_id=TENANT_A, request=stage_req1)
        assert st1_rep.disposition == PersistDisposition.REPLAYED
        assert (
            st1_rep.generation.contract.corpus_generation_id
            == st1.generation.contract.corpus_generation_id
        )

        # F25: Same job_id with altered manifest rejects MANIFEST_CONFLICT
        with pytest.raises(KnowledgeManifestConflictError):
            await svc.stage_generation(
                tenant_id=TENANT_A,
                request=StageGenerationInput(
                    ingestion_job_id=job1,
                    eligible_document_revision_ids=(),
                    eligible_chunk_ids=(),
                    embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                    eligibility_cutoff=cutoff,
                    eligibility_evidence_sha256="e" * 64,
                    claimed_by="worker-1",
                ),
            )

        # F33: Cannot activate STAGING generation without proof -> UNVERIFIED_GENERATION
        assert st1.generation.claim_token is not None
        with pytest.raises(KnowledgeLifecycleError) as exc_unver:
            await svc.activate_generation(
                tenant_id=TENANT_A,
                request=ActivateGenerationInput(
                    corpus_generation_id=st1.generation.contract.corpus_generation_id,
                    expected_claim_token=st1.generation.claim_token,
                    expected_state_revision=0,
                ),
            )
        assert exc_unver.value.code == KnowledgeFailureCode.UNVERIFIED_GENERATION

        # 2. F32: Verify (outside DB tx!) -> VERIFYING -> ACTIVATE -> ACTIVE + valid citation
        ver1 = await svc.verify_and_record_generation(
            tenant_id=TENANT_A,
            corpus_generation_id=st1.generation.contract.corpus_generation_id,
            expected_claim_token=st1.generation.claim_token,
            expected_state_revision=0,
        )
        assert ver1.op == GenerationTransitionOp.VERIFY_INITIAL
        assert ver1.generation.contract.state == CorpusGenerationState.VERIFYING
        assert ver1.generation.state_revision == 1
        assert tx_during_verify == [
            0
        ]  # Proven zero open DB transactions during port call!

        act1 = await svc.activate_generation(
            tenant_id=TENANT_A,
            request=ActivateGenerationInput(
                corpus_generation_id=st1.generation.contract.corpus_generation_id,
                expected_claim_token=st1.generation.claim_token,
                expected_state_revision=1,
            ),
        )
        assert act1.superseded_generation_id is None
        assert act1.activated.contract.state == CorpusGenerationState.ACTIVE
        assert act1.activated.claim_token is None
        active = await svc.get_active_generation(tenant_id=TENANT_A)
        assert active is not None and active.contract.activation_epoch == 1
        cit = await svc.reconstruct_active_citation(
            tenant_id=TENANT_A,
            corpus_generation_id=act1.activated.contract.corpus_generation_id,
            chunk_id=seeded["chunk_id"],
            excerpt="Pool stable.",
        )
        assert cit.corpus_generation_id == act1.activated.contract.corpus_generation_id

        # 3. F26 & F39: Deliberate new job allocates epoch 2, supersedes epoch 1; stale owner gets CLAIM_LOST
        st2 = await svc.stage_generation(
            tenant_id=TENANT_A,
            request=StageGenerationInput(
                ingestion_job_id=uuid4(),
                eligible_document_revision_ids=(seeded["doc_id"],),
                eligible_chunk_ids=(seeded["chunk_id"],),
                embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                eligibility_cutoff=cutoff,
                eligibility_evidence_sha256="e" * 64,
                claimed_by="worker-2",
                lease_seconds=60,
            ),
        )
        assert st2.generation.contract.activation_epoch == 2
        assert st2.generation.claim_token is not None
        ver2 = await svc.verify_and_record_generation(
            tenant_id=TENANT_A,
            corpus_generation_id=st2.generation.contract.corpus_generation_id,
            expected_claim_token=st2.generation.claim_token,
            expected_state_revision=0,
        )
        act2 = await svc.activate_generation(
            tenant_id=TENANT_A,
            request=ActivateGenerationInput(
                corpus_generation_id=st2.generation.contract.corpus_generation_id,
                expected_claim_token=st2.generation.claim_token,
                expected_state_revision=ver2.generation.state_revision,
            ),
        )
        assert (
            act2.superseded_generation_id
            == act1.activated.contract.corpus_generation_id
        )
        ep1_after = await svc.get_generation(
            tenant_id=TENANT_A,
            corpus_generation_id=act1.activated.contract.corpus_generation_id,
        )
        assert (
            ep1_after is not None
            and ep1_after.contract.state == CorpusGenerationState.SUPERSEDED
        )
        # Also exercise RETIRE_SUPERSEDED explicitly
        ret_sup1 = await svc.retire_generation(
            tenant_id=TENANT_A,
            request=RetireGenerationInput(
                corpus_generation_id=ep1_after.contract.corpus_generation_id,
                expected_state_revision=ep1_after.state_revision,
            ),
        )
        assert ret_sup1.op == GenerationTransitionOp.RETIRE_SUPERSEDED
        assert ret_sup1.generation.contract.state == CorpusGenerationState.RETIRED

        # F39: Stale owner of epoch 1 retrying with its old cleared token gets CLAIM_LOST
        with pytest.raises(KnowledgeClaimLostError):
            await svc.activate_generation(
                tenant_id=TENANT_A,
                request=ActivateGenerationInput(
                    corpus_generation_id=act1.activated.contract.corpus_generation_id,
                    expected_claim_token=st1.generation.claim_token,
                    expected_state_revision=1,
                ),
            )

        # 4. F34, F35, F36, F37: 1-second controlled lease expiry -> reclaim STAGING -> reclaim VERIFYING (clears proof!) -> exhaust 3rd attempt
        st_rec = await svc.stage_generation(
            tenant_id=TENANT_A,
            request=StageGenerationInput(
                ingestion_job_id=uuid4(),
                eligible_document_revision_ids=(seeded["doc_id"],),
                eligible_chunk_ids=(seeded["chunk_id"],),
                embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                eligibility_cutoff=cutoff,
                eligibility_evidence_sha256="e" * 64,
                claimed_by="worker-exp-1",
                lease_seconds=1,
            ),
        )
        assert st_rec.generation.claim_expires_at is not None
        assert st_rec.generation.claim_token is not None
        old_tok1 = st_rec.generation.claim_token
        await _wait_until_pg_clock_reaches(engine, st_rec.generation.claim_expires_at)

        # F34: Expired claim cannot complete verification -> CLAIM_LOST
        with pytest.raises(KnowledgeClaimLostError):
            await svc.verify_and_record_generation(
                tenant_id=TENANT_A,
                corpus_generation_id=st_rec.generation.contract.corpus_generation_id,
                expected_claim_token=old_tok1,
                expected_state_revision=0,
            )

        # F35: Recover expired STAGING -> attempt 2, new claim token
        rec1 = await svc.recover_expired_generations(
            tenant_id=TENANT_A,
            request=RecoverGenerationsInput(claimed_by="worker-exp-2", lease_seconds=1),
        )
        assert len(rec1.entries) == 1
        assert rec1.entries[0].op == GenerationTransitionOp.RECLAIM_STAGING
        g_att2 = rec1.entries[0].generation
        assert g_att2.attempt_count == 2 and g_att2.state_revision == 1
        assert g_att2.claim_token is not None and g_att2.claim_token != old_tok1

        # Verify on attempt 2 -> VERIFYING (proof populated)
        ver_att2 = await svc.verify_and_record_generation(
            tenant_id=TENANT_A,
            corpus_generation_id=g_att2.contract.corpus_generation_id,
            expected_claim_token=g_att2.claim_token,
            expected_state_revision=1,
        )
        assert ver_att2.generation.verified_at is not None
        assert ver_att2.generation.claim_expires_at is not None

        # Expire attempt 2 while VERIFYING -> F36: reclaim clears proof atomically while staying VERIFYING!
        await _wait_until_pg_clock_reaches(engine, ver_att2.generation.claim_expires_at)
        rec2 = await svc.recover_expired_generations(
            tenant_id=TENANT_A,
            request=RecoverGenerationsInput(claimed_by="worker-exp-3", lease_seconds=1),
        )
        assert len(rec2.entries) == 1
        assert rec2.entries[0].op == GenerationTransitionOp.RECLAIM_VERIFYING
        g_att3 = rec2.entries[0].generation
        assert g_att3.contract.state == CorpusGenerationState.VERIFYING
        assert g_att3.attempt_count == 3 and g_att3.verified_at is None
        assert g_att3.claim_token is not None and g_att3.claim_expires_at is not None

        # F36: Cannot activate after reclaim until fresh proof is persisted -> UNVERIFIED_GENERATION
        with pytest.raises(KnowledgeLifecycleError) as exc_clrd:
            await svc.activate_generation(
                tenant_id=TENANT_A,
                request=ActivateGenerationInput(
                    corpus_generation_id=g_att3.contract.corpus_generation_id,
                    expected_claim_token=g_att3.claim_token,
                    expected_state_revision=g_att3.state_revision,
                ),
            )
        assert exc_clrd.value.code == KnowledgeFailureCode.UNVERIFIED_GENERATION

        # Exercise VERIFY_REFRESH on attempt 3 (proof NULL -> populated) + exact proof replay (REPLAYED, no rev bump!)
        ver_att3 = await svc.verify_and_record_generation(
            tenant_id=TENANT_A,
            corpus_generation_id=g_att3.contract.corpus_generation_id,
            expected_claim_token=g_att3.claim_token,
            expected_state_revision=g_att3.state_revision,
        )
        assert ver_att3.op == GenerationTransitionOp.VERIFY_REFRESH
        assert ver_att3.generation.verified_at is not None
        assert ver_att3.generation.claim_expires_at is not None

        # Exact replay of already-accepted proof via record_verification_proof returns REPLAYED without bumping revision
        async with engine.connect() as conn:
            await conn.execute(
                text(
                    "SELECT pg_catalog.set_config('app.current_tenant_id', :tid, true)"
                ),
                {"tid": str(TENANT_A)},
            )
            stored_ver_bytes = (
                await conn.execute(
                    text(
                        "SELECT verification_receipt_bytes FROM public.kb_corpus_generations "
                        "WHERE tenant_id = :tid AND corpus_generation_id = :gid"
                    ),
                    {
                        "tid": str(TENANT_A),
                        "gid": str(g_att3.contract.corpus_generation_id),
                    },
                )
            ).scalar_one()
        rep_ver3 = await svc.record_verification_proof(
            tenant_id=TENANT_A,
            request=VerifyGenerationInput(
                corpus_generation_id=g_att3.contract.corpus_generation_id,
                expected_claim_token=g_att3.claim_token,
                expected_state_revision=ver_att3.generation.state_revision,
                proof=GenerationVerificationProof(
                    receipt_bytes=bytes(stored_ver_bytes),
                    receipt_sha256=_sha256_hex(bytes(stored_ver_bytes)),
                    verified_at=ver_att3.generation.verified_at,
                    verified_chunk_count=1,
                ),
            ),
        )
        assert rep_ver3.disposition == PersistDisposition.REPLAYED
        assert rep_ver3.generation.state_revision == ver_att3.generation.state_revision

        # Expire 3rd attempt -> F37: EXHAUST_EXPIRED -> FAILED(ATTEMPT_EXHAUSTED), claim+proof cleared
        await _wait_until_pg_clock_reaches(engine, ver_att3.generation.claim_expires_at)
        rec3 = await svc.recover_expired_generations(
            tenant_id=TENANT_A,
            request=RecoverGenerationsInput(
                claimed_by="worker-reaper", lease_seconds=1
            ),
        )
        assert len(rec3.entries) == 1
        assert rec3.entries[0].op == GenerationTransitionOp.EXHAUST_EXPIRED
        g_exh = rec3.entries[0].generation
        assert g_exh.contract.state == CorpusGenerationState.FAILED
        assert g_exh.failure_code == GenerationFailureReason.ATTEMPT_EXHAUSTED.value
        assert g_exh.claim_token is None and g_exh.verified_at is None

        # 5. F38: Explicit FAIL_LIVE preserves current ACTIVE epoch 2 intact
        st_fail = await svc.stage_generation(
            tenant_id=TENANT_A,
            request=StageGenerationInput(
                ingestion_job_id=uuid4(),
                eligible_document_revision_ids=(seeded["doc_id"],),
                eligible_chunk_ids=(seeded["chunk_id"],),
                embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                eligibility_cutoff=cutoff,
                eligibility_evidence_sha256="e" * 64,
                claimed_by="worker-fail",
                lease_seconds=60,
            ),
        )
        assert st_fail.generation.claim_token is not None
        fl = await svc.fail_generation(
            tenant_id=TENANT_A,
            request=FailGenerationInput(
                corpus_generation_id=st_fail.generation.contract.corpus_generation_id,
                expected_claim_token=st_fail.generation.claim_token,
                expected_state_revision=0,
                failure_code=GenerationFailureReason.INDEX_WORK_FAILED,
            ),
        )
        assert fl.op == GenerationTransitionOp.FAIL_LIVE
        assert fl.generation.contract.state == CorpusGenerationState.FAILED
        still_act = await svc.get_active_generation(tenant_id=TENANT_A)
        assert still_act is not None and still_act.contract.activation_epoch == 2

        # 6. F40 & F41: Concurrent activation race (epoch 5 vs epoch 6) + retire high-water protection
        st5 = await svc.stage_generation(
            tenant_id=TENANT_A,
            request=StageGenerationInput(
                ingestion_job_id=uuid4(),
                eligible_document_revision_ids=(seeded["doc_id"],),
                eligible_chunk_ids=(seeded["chunk_id"],),
                embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                eligibility_cutoff=cutoff,
                eligibility_evidence_sha256="e" * 64,
                claimed_by="worker-5",
                lease_seconds=60,
            ),
        )
        st6 = await svc.stage_generation(
            tenant_id=TENANT_A,
            request=StageGenerationInput(
                ingestion_job_id=uuid4(),
                eligible_document_revision_ids=(seeded["doc_id"],),
                eligible_chunk_ids=(seeded["chunk_id"],),
                embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                eligibility_cutoff=cutoff,
                eligibility_evidence_sha256="e" * 64,
                claimed_by="worker-6",
                lease_seconds=60,
            ),
        )
        assert (
            st5.generation.claim_token is not None
            and st6.generation.claim_token is not None
        )
        assert st5.generation.contract.activation_epoch == 5
        assert st6.generation.contract.activation_epoch == 6

        v5 = await svc.verify_and_record_generation(
            tenant_id=TENANT_A,
            corpus_generation_id=st5.generation.contract.corpus_generation_id,
            expected_claim_token=st5.generation.claim_token,
            expected_state_revision=0,
        )
        v6 = await svc.verify_and_record_generation(
            tenant_id=TENANT_A,
            corpus_generation_id=st6.generation.contract.corpus_generation_id,
            expected_claim_token=st6.generation.claim_token,
            expected_state_revision=0,
        )

        # F40: Barrier race between valid VERIFYING epoch 5 and epoch 6
        barrier = asyncio.Barrier(2)

        async def _try_activate(gid: UUID, tok: UUID, rev: int) -> str:
            await barrier.wait()
            try:
                await svc.activate_generation(
                    tenant_id=TENANT_A,
                    request=ActivateGenerationInput(
                        corpus_generation_id=gid,
                        expected_claim_token=tok,
                        expected_state_revision=rev,
                    ),
                )
                return "ACTIVATED"
            except KnowledgeLifecycleError as exc:
                return exc.code.value

        res5, res6 = await asyncio.gather(
            _try_activate(
                st5.generation.contract.corpus_generation_id,
                st5.generation.claim_token,
                v5.generation.state_revision,
            ),
            _try_activate(
                st6.generation.contract.corpus_generation_id,
                st6.generation.claim_token,
                v6.generation.state_revision,
            ),
        )
        assert res6 == "ACTIVATED"
        assert res5 in ("ACTIVATED", KnowledgeFailureCode.STALE_GENERATION.value)
        sole_active = await svc.get_active_generation(tenant_id=TENANT_A)
        assert sole_active is not None and sole_active.contract.activation_epoch == 6

        # F41: Stage epoch 7 and epoch 8, activate 8, retire 8 (no ACTIVE pointer), verify epoch 7 gets STALE_GENERATION!
        st7 = await svc.stage_generation(
            tenant_id=TENANT_A,
            request=StageGenerationInput(
                ingestion_job_id=uuid4(),
                eligible_document_revision_ids=(seeded["doc_id"],),
                eligible_chunk_ids=(seeded["chunk_id"],),
                embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                eligibility_cutoff=cutoff,
                eligibility_evidence_sha256="e" * 64,
                claimed_by="worker-7",
                lease_seconds=60,
            ),
        )
        st8 = await svc.stage_generation(
            tenant_id=TENANT_A,
            request=StageGenerationInput(
                ingestion_job_id=uuid4(),
                eligible_document_revision_ids=(seeded["doc_id"],),
                eligible_chunk_ids=(seeded["chunk_id"],),
                embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                eligibility_cutoff=cutoff,
                eligibility_evidence_sha256="e" * 64,
                claimed_by="worker-8",
                lease_seconds=60,
            ),
        )
        assert (
            st7.generation.claim_token is not None
            and st8.generation.claim_token is not None
        )
        v7 = await svc.verify_and_record_generation(
            tenant_id=TENANT_A,
            corpus_generation_id=st7.generation.contract.corpus_generation_id,
            expected_claim_token=st7.generation.claim_token,
            expected_state_revision=0,
        )
        v8 = await svc.verify_and_record_generation(
            tenant_id=TENANT_A,
            corpus_generation_id=st8.generation.contract.corpus_generation_id,
            expected_claim_token=st8.generation.claim_token,
            expected_state_revision=0,
        )
        act8 = await svc.activate_generation(
            tenant_id=TENANT_A,
            request=ActivateGenerationInput(
                corpus_generation_id=st8.generation.contract.corpus_generation_id,
                expected_claim_token=st8.generation.claim_token,
                expected_state_revision=v8.generation.state_revision,
            ),
        )
        ret8 = await svc.retire_generation(
            tenant_id=TENANT_A,
            request=RetireGenerationInput(
                corpus_generation_id=act8.activated.contract.corpus_generation_id,
                expected_state_revision=act8.activated.state_revision,
            ),
        )
        assert ret8.op == GenerationTransitionOp.RETIRE_ACTIVE
        assert await svc.get_active_generation(tenant_id=TENANT_A) is None

        # High-water = 8 retained across RETIRED -> epoch 7 rejected STALE_GENERATION
        with pytest.raises(KnowledgeLifecycleError) as exc_hw:
            await svc.activate_generation(
                tenant_id=TENANT_A,
                request=ActivateGenerationInput(
                    corpus_generation_id=st7.generation.contract.corpus_generation_id,
                    expected_claim_token=st7.generation.claim_token,
                    expected_state_revision=v7.generation.state_revision,
                ),
            )
        assert exc_hw.value.code == KnowledgeFailureCode.STALE_GENERATION

        # 7. F42: Fault-injected failure right after superseding old ACTIVE rolls back BOTH updates!
        st9 = await svc.stage_generation(
            tenant_id=TENANT_A,
            request=StageGenerationInput(
                ingestion_job_id=uuid4(),
                eligible_document_revision_ids=(seeded["doc_id"],),
                eligible_chunk_ids=(seeded["chunk_id"],),
                embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                eligibility_cutoff=cutoff,
                eligibility_evidence_sha256="e" * 64,
                claimed_by="worker-9",
                lease_seconds=60,
            ),
        )
        assert st9.generation.claim_token is not None
        v9 = await svc.verify_and_record_generation(
            tenant_id=TENANT_A,
            corpus_generation_id=st9.generation.contract.corpus_generation_id,
            expected_claim_token=st9.generation.claim_token,
            expected_state_revision=0,
        )
        act9 = await svc.activate_generation(
            tenant_id=TENANT_A,
            request=ActivateGenerationInput(
                corpus_generation_id=st9.generation.contract.corpus_generation_id,
                expected_claim_token=st9.generation.claim_token,
                expected_state_revision=v9.generation.state_revision,
            ),
        )
        st10 = await svc.stage_generation(
            tenant_id=TENANT_A,
            request=StageGenerationInput(
                ingestion_job_id=uuid4(),
                eligible_document_revision_ids=(seeded["doc_id"],),
                eligible_chunk_ids=(seeded["chunk_id"],),
                embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                eligibility_cutoff=cutoff,
                eligibility_evidence_sha256="e" * 64,
                claimed_by="worker-10",
                lease_seconds=60,
            ),
        )
        assert st10.generation.claim_token is not None
        v10 = await svc.verify_and_record_generation(
            tenant_id=TENANT_A,
            corpus_generation_id=st10.generation.contract.corpus_generation_id,
            expected_claim_token=st10.generation.claim_token,
            expected_state_revision=0,
        )

        # Inject failure right after the SUPERSEDED UPDATE before the ACTIVE UPDATE
        class _FaultAfterSupersedeSession(AsyncSession):
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                super().__init__(*args, **kwargs)
                self._saw_supersede = False

            async def execute(self, statement: Any, *args: Any, **kwargs: Any) -> Any:
                sql = str(statement)
                if self._saw_supersede and "UPDATE kb_corpus_generations" in sql:
                    raise RuntimeError("Injected fault before winner ACTIVE update")
                res = await super().execute(statement, *args, **kwargs)
                if "UPDATE kb_corpus_generations" in sql:
                    self._saw_supersede = True
                return res

        fault_svc = KnowledgeMetadataService(
            lambda: _FaultAfterSupersedeSession(engine, expire_on_commit=False),
            verification_port=port,
        )
        with pytest.raises(Exception):
            await fault_svc.activate_generation(
                tenant_id=TENANT_A,
                request=ActivateGenerationInput(
                    corpus_generation_id=st10.generation.contract.corpus_generation_id,
                    expected_claim_token=st10.generation.claim_token,
                    expected_state_revision=v10.generation.state_revision,
                ),
            )
        # Verify full atomic rollback: epoch 9 STILL ACTIVE, epoch 10 STILL VERIFYING!
        after_fault_act = await svc.get_active_generation(tenant_id=TENANT_A)
        assert (
            after_fault_act is not None
            and after_fault_act.contract.corpus_generation_id
            == act9.activated.contract.corpus_generation_id
        )
        after_fault_10 = await svc.get_generation(
            tenant_id=TENANT_A,
            corpus_generation_id=st10.generation.contract.corpus_generation_id,
        )
        assert (
            after_fault_10 is not None
            and after_fault_10.contract.state == CorpusGenerationState.VERIFYING
        )

        # 8. F46: Soft-deleting referenced source BEFORE activation rejects SOURCE_DELETED and preserves epoch 9
        await svc.soft_delete_source(tenant_id=TENANT_A, source_id=seeded["source_id"])
        with pytest.raises(KnowledgeSourceDeletedError):
            await svc.activate_generation(
                tenant_id=TENANT_A,
                request=ActivateGenerationInput(
                    corpus_generation_id=st10.generation.contract.corpus_generation_id,
                    expected_claim_token=st10.generation.claim_token,
                    expected_state_revision=v10.generation.state_revision,
                ),
            )
        # Existing ACTIVE epoch 9 stays ACTIVE, but active citation immediately rejects SOURCE_DELETED!
        with pytest.raises(KnowledgeSourceDeletedError):
            await svc.reconstruct_active_citation(
                tenant_id=TENANT_A,
                corpus_generation_id=act9.activated.contract.corpus_generation_id,
                chunk_id=seeded["chunk_id"],
                excerpt="Pool stable.",
            )

        # 9. F44: Coherent empty ACTIVE corpus generation on Tenant B
        st_empty = await svc.stage_generation(
            tenant_id=TENANT_B,
            request=StageGenerationInput(
                ingestion_job_id=uuid4(),
                eligible_document_revision_ids=(),
                eligible_chunk_ids=(),
                embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                eligibility_cutoff=cutoff,
                eligibility_evidence_sha256="e" * 64,
                claimed_by="worker-empty",
                lease_seconds=60,
            ),
        )
        assert st_empty.generation.claim_token is not None
        v_empty = await svc.verify_and_record_generation(
            tenant_id=TENANT_B,
            corpus_generation_id=st_empty.generation.contract.corpus_generation_id,
            expected_claim_token=st_empty.generation.claim_token,
            expected_state_revision=0,
        )
        assert v_empty.generation.verified_at is not None
        act_empty = await svc.activate_generation(
            tenant_id=TENANT_B,
            request=ActivateGenerationInput(
                corpus_generation_id=st_empty.generation.contract.corpus_generation_id,
                expected_claim_token=st_empty.generation.claim_token,
                expected_state_revision=v_empty.generation.state_revision,
            ),
        )
        assert act_empty.activated.contract.state == CorpusGenerationState.ACTIVE
        assert act_empty.activated.contract.eligible_chunk_count == 0
        assert act_empty.activated.contract.eligible_document_revision_ids == ()
    finally:
        await engine.dispose()
        await _teardown_pg16(ctx)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_s1_r1_live_pg16_regressions_cutoff_receipts_and_pre_port_guard() -> None:
    """Live PG16 regressions for BLK-S1-01, BLK-S1-02 (corpus + source), and BLK-S1-03."""
    ctx = await _provision_pg16_with_runtime_role()
    engine = create_async_engine(ctx["runtime_async_dsn"], future=True)
    admin = await asyncpg.connect(ctx["admin_dsn"], timeout=10)

    async def _db_now() -> datetime:
        async with engine.connect() as conn:
            val = (
                await conn.execute(text("SELECT pg_catalog.clock_timestamp()"))
            ).scalar_one()
        return val.astimezone(timezone.utc)

    port = _FixtureVerificationPort(db_clock_fn=_db_now)
    svc = KnowledgeMetadataService(
        lambda: AsyncSession(engine, expire_on_commit=False),
        verification_port=port,
    )
    policy = svc.policy
    kp_fp = compute_knowledge_policy_fingerprint(policy)
    red_fp = compute_redaction_policy_fingerprint(policy)
    chk_fp = compute_chunk_policy_fingerprint(policy)
    idx_fp = compute_index_config_fingerprint(policy)
    tok_rev = policy.chunking.tokenizer_revision
    emb_rev = policy.embedding.revision

    try:
        seeded = await _seed_source_doc_chunk(
            svc, tenant_id=TENANT_A, key="runbooks/s1-r1"
        )

        # 1. BLK-S1-01: Future eligibility_cutoff (> db_now) rejects PROVENANCE_INVALID with 0 staged rows
        future_cutoff = (await _db_now()) + timedelta(hours=1)
        with pytest.raises(KnowledgeProvenanceError):
            await svc.stage_generation(
                tenant_id=TENANT_A,
                request=StageGenerationInput(
                    ingestion_job_id=uuid4(),
                    eligible_document_revision_ids=(seeded["doc_id"],),
                    eligible_chunk_ids=(seeded["chunk_id"],),
                    embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                    eligibility_cutoff=future_cutoff,
                    eligibility_evidence_sha256="e" * 64,
                    claimed_by="worker-fut",
                    lease_seconds=60,
                ),
            )
        gen_count = await admin.fetchval(
            "SELECT count(*) FROM public.kb_corpus_generations WHERE tenant_id = $1",
            TENANT_A,
        )
        assert gen_count == 0

        # 2. BLK-S1-03: verify_and_record_generation rejects already-verified VERIFYING BEFORE calling port
        valid_cutoff = await _db_now()
        st1 = await svc.stage_generation(
            tenant_id=TENANT_A,
            request=StageGenerationInput(
                ingestion_job_id=uuid4(),
                eligible_document_revision_ids=(seeded["doc_id"],),
                eligible_chunk_ids=(seeded["chunk_id"],),
                embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                eligibility_cutoff=valid_cutoff,
                eligibility_evidence_sha256="e" * 64,
                claimed_by="worker-av",
                lease_seconds=60,
            ),
        )
        assert st1.generation.claim_token is not None
        ver1 = await svc.verify_and_record_generation(
            tenant_id=TENANT_A,
            corpus_generation_id=st1.generation.contract.corpus_generation_id,
            expected_claim_token=st1.generation.claim_token,
            expected_state_revision=0,
        )
        calls_before = port.calls
        with pytest.raises(KnowledgeLifecycleError) as exc_av:
            await svc.verify_and_record_generation(
                tenant_id=TENANT_A,
                corpus_generation_id=st1.generation.contract.corpus_generation_id,
                expected_claim_token=st1.generation.claim_token,
                expected_state_revision=ver1.generation.state_revision,
            )
        assert exc_av.value.code == KnowledgeFailureCode.INVALID_TRANSITION
        assert (
            port.calls == calls_before
        )  # Zero external verification port invocations!

        # 3. BLK-S1-02 (corpus receipt): Direct-inserted generation with empty {} receipt fails verify & recovery
        forged_rcpt = b"{}"
        forged_sha = _sha256_hex(forged_rcpt)
        doc_len = await admin.fetchval(
            "SELECT byte_length FROM public.kb_document_revisions WHERE tenant_id = $1 AND document_revision_id = $2",
            TENANT_A,
            seeded["doc_id"],
        )
        chk_len = await admin.fetchval(
            "SELECT octet_length(chunk_text) FROM public.kb_chunks WHERE tenant_id = $1 AND chunk_id = $2",
            TENANT_A,
            seeded["chunk_id"],
        )
        ep2 = 2
        gid2 = derive_corpus_generation_id(
            TENANT_A,
            (seeded["doc_id"],),
            policy.embedding.model_id,
            SYNTHETIC_ARTIFACT_SHA,
            idx_fp,
            ep2,
        )
        mfp = compute_corpus_manifest_fingerprint(
            TENANT_A,
            (seeded["doc_id"],),
            (seeded["chunk_id"],),
            policy.embedding.model_id,
            SYNTHETIC_ARTIFACT_SHA,
            idx_fp,
        )
        tok2 = uuid4()
        now2 = await _db_now()
        exp2 = now2 + timedelta(seconds=1)
        async with admin.transaction():
            await admin.execute(
                "SELECT pg_catalog.set_config('app.current_tenant_id', $1, true)",
                str(TENANT_A),
            )
            await admin.execute(
                "SELECT pg_catalog.pg_advisory_xact_lock("
                "pg_catalog.hashtext('aegisops:phase6:kb:tenant/v1'), "
                "pg_catalog.hashtext($1))",
                str(TENANT_A),
            )
            await admin.execute(
                """
                INSERT INTO public.kb_corpus_generations (
                    tenant_id, corpus_generation_id, ingestion_job_id, schema_version,
                    activation_epoch, state, state_revision,
                    eligible_document_revision_ids, eligible_chunk_ids, eligible_chunk_count,
                    corpus_document_bytes, corpus_chunk_bytes,
                    knowledge_policy_fingerprint, chunk_policy_fingerprint, tokenizer_revision,
                    embedding_model_id, embedding_revision, embedding_artifact_sha256,
                    embedding_dimension, index_config_fingerprint, corpus_manifest_fingerprint,
                    eligibility_cutoff, eligibility_receipt_bytes, eligibility_receipt_sha256,
                    created_at, updated_at, attempt_count,
                    claim_token, claimed_by, claimed_at, claim_expires_at
                ) VALUES (
                    $1,$2,$3,'phase6-corpus-generation/1.0',
                    $4,'STAGING',0,
                    $5,$6,1,
                    $7,$8,
                    $9,$10,$11,
                    $12,$13,$14,
                    $15,$16,$17,
                    $18,$19,$20,
                    $18,$18,1,
                    $21,'forger',$18,$22
                )
                """,
                TENANT_A,
                gid2,
                uuid4(),
                Decimal(ep2),
                [seeded["doc_id"]],
                [seeded["chunk_id"]],
                doc_len,
                chk_len,
                kp_fp,
                chk_fp,
                tok_rev,
                policy.embedding.model_id,
                emb_rev,
                SYNTHETIC_ARTIFACT_SHA,
                policy.embedding.dimension,
                idx_fp,
                mfp,
                now2,
                forged_rcpt,
                forged_sha,
                tok2,
                exp2,
            )
            await admin.execute(
                "SELECT pg_catalog.set_config('app.kb_expected_state_revision', '0', true)"
            )
            await admin.execute(
                "SELECT pg_catalog.set_config('app.kb_expected_claim_token', $1, true)",
                str(tok2),
            )
            await admin.execute(
                "INSERT INTO public.kb_generation_chunks (tenant_id, corpus_generation_id, chunk_id, created_at) "
                "VALUES ($1, $2, $3, $4)",
                TENANT_A,
                gid2,
                seeded["chunk_id"],
                now2,
            )

        with pytest.raises(KnowledgeProvenanceError):
            await svc.verify_and_record_generation(
                tenant_id=TENANT_A,
                corpus_generation_id=gid2,
                expected_claim_token=tok2,
                expected_state_revision=0,
            )
        await _wait_until_pg_clock_reaches(engine, exp2)
        with pytest.raises(KnowledgeProvenanceError):
            await svc.recover_expired_generations(
                tenant_id=TENANT_A,
                request=RecoverGenerationsInput(
                    claimed_by="worker-rec", lease_seconds=60
                ),
            )
        assert await svc.get_active_generation(tenant_id=TENANT_A) is None

        # 4. BLK-S1-02 (source receipt): Direct-inserted document revision with empty {} receipt fails stage_generation
        t0 = datetime.now(timezone.utc) - timedelta(minutes=10)
        raw_src = "Runbook beta.\nPool stable."
        disp, _, canon = normalize_and_screen_source_text(raw_src, policy)
        assert str(disp) == "ACCEPT_CANONICAL_TEXT" and canon is not None
        raw_bytes = canon.encode("utf-8")
        csha = compute_content_sha256(raw_bytes)
        sid_b = derive_knowledge_source_id(
            TENANT_B, KnowledgeSourceType.REVIEWED_RUNBOOK, "rb/forged-src"
        )
        did_b = derive_document_revision_id(sid_b, "rev-1", csha, red_fp)
        c_sha = compute_chunk_text_sha256(canon)
        cid_b = derive_chunk_id(did_b, chk_fp, 0, 0, len(canon), c_sha)
        vf, vu = t0 - timedelta(days=1), t0 + timedelta(days=30)
        async with admin.transaction():
            await admin.execute(
                "SELECT pg_catalog.set_config('app.current_tenant_id', $1, true)",
                str(TENANT_B),
            )
            await admin.execute(
                "SELECT pg_catalog.pg_advisory_xact_lock("
                "pg_catalog.hashtext('aegisops:phase6:kb:tenant/v1'), "
                "pg_catalog.hashtext($1))",
                str(TENANT_B),
            )
            await admin.execute(
                "INSERT INTO public.kb_sources (tenant_id, source_id, schema_version, source_type, canonical_source_key, title, is_deleted, deleted_at, created_at, updated_at) "
                "VALUES ($1,$2,'phase6-knowledge-source/1.0','reviewed_runbook','rb/forged-src','Forged',false,NULL,$3,$3)",
                TENANT_B,
                sid_b,
                t0,
            )
            await admin.execute(
                "INSERT INTO public.kb_document_revisions (tenant_id, document_revision_id, source_id, schema_version, source_revision, content_sha256, raw_source_sha256, redaction_policy_fingerprint, knowledge_policy_fingerprint, byte_length, sanitized_content_bytes, tokenizer_revision, created_at, reviewed_at, available_at, resolved_at, valid_from, valid_until, eligibility_receipt_bytes, eligibility_receipt_sha256) "
                "VALUES ($1,$2,$3,'phase6-knowledge-document-revision/1.0','rev-1',$4,$5,$6,$7,$8,$9,$10,$11,$11,$11,NULL,$12,$13,$14,$15)",
                TENANT_B,
                did_b,
                sid_b,
                csha,
                compute_content_sha256(raw_src),
                red_fp,
                kp_fp,
                len(raw_bytes),
                raw_bytes,
                tok_rev,
                t0,
                vf,
                vu,
                forged_rcpt,
                forged_sha,
            )
            await admin.execute(
                "INSERT INTO public.kb_chunks (tenant_id, chunk_id, document_revision_id, schema_version, chunk_policy_fingerprint, chunk_index, char_start, char_end, section_path, token_count, tokenizer_revision, embedding_revision, chunk_text, chunk_text_sha256) "
                "VALUES ($1,$2,$3,'phase6-knowledge-chunk/1.0',$4,0,0,$5,'s1',4,$6,$7,$8,$9)",
                TENANT_B,
                cid_b,
                did_b,
                chk_fp,
                len(canon),
                tok_rev,
                emb_rev,
                canon,
                c_sha,
            )
        with pytest.raises(KnowledgeProvenanceError):
            await svc.stage_generation(
                tenant_id=TENANT_B,
                request=StageGenerationInput(
                    ingestion_job_id=uuid4(),
                    eligible_document_revision_ids=(did_b,),
                    eligible_chunk_ids=(cid_b,),
                    embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                    eligibility_cutoff=await _db_now(),
                    eligibility_evidence_sha256="e" * 64,
                    claimed_by="worker-fsrc",
                    lease_seconds=60,
                ),
            )
        gen_count_b = await admin.fetchval(
            "SELECT count(*) FROM public.kb_corpus_generations WHERE tenant_id = $1",
            TENANT_B,
        )
        assert gen_count_b == 0
    finally:
        await admin.close()
        await engine.dispose()
        await _teardown_pg16(ctx)
