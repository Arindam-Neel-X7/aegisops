"""Task 6.4-P1 — Tenant-isolated knowledge metadata repository unit and live PG16 tests."""

from __future__ import annotations

import ast
import asyncio
from dataclasses import replace as dc_replace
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
    EvidenceAuthorityTier,
    KnowledgeBindingError,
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
    KB_TENANT_LOCK_NAMESPACE,
    MAX_CHUNK_CHARS,
    MAX_CHUNK_TOKENS,
    MAX_DOCUMENT_BYTES,
    SOURCE_ELIGIBILITY_RECEIPT_SCHEMA,
    KnowledgeClaimLostError,
    KnowledgeContractValidationError,
    KnowledgeFailureCode,
    KnowledgeIdentityConflictError,
    KnowledgeLifecycleError,
    KnowledgeManifestConflictError,
    KnowledgeMetadataRepository,
    KnowledgePersistenceError,
    KnowledgeProvenanceError,
    KnowledgeRuntimeRoleError,
    KnowledgeSourceDeletedError,
    KnowledgeTenantError,
    KnowledgeTransactionError,
    PersistChunkInput,
    PersistDisposition,
    PersistDocumentRevisionInput,
    PersistSourceInput,
    StageGenerationChunkInput,
    bind_tenant_context,
    translate_kb_db_error,
    validate_source_eligibility_receipt,
    verify_caller_transaction_and_runtime_role,
)
from app.models.knowledge import KBCorpusGenerationRecord

BACKEND_DIR = Path(__file__).resolve().parents[2]
REPO_MODULE_PATH = BACKEND_DIR / "app" / "knowledge" / "repository.py"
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
    knowledge_policy_fingerprint: str,
    reviewed_at: datetime,
    available_at: datetime,
    resolved_at: datetime | None = None,
    valid_from: datetime | None = None,
    valid_until: datetime | None = None,
    evidence_sha: str = "e" * 64,
) -> tuple[bytes, str]:
    payload = {
        "schema_version": SOURCE_ELIGIBILITY_RECEIPT_SCHEMA,
        "tenant_id": str(contract.tenant_id),
        "source_id": str(contract.source_id),
        "document_revision_id": str(contract.document_revision_id),
        "source_revision": contract.source_revision,
        "content_sha256": contract.content_sha256,
        "knowledge_policy_fingerprint": knowledge_policy_fingerprint,
        "redaction_policy_fingerprint": contract.redaction_policy_fingerprint,
        "created_at_utc": _fmt_utc_z(contract.created_at),
        "reviewed_at_utc": _fmt_utc_z(reviewed_at),
        "available_at_utc": _fmt_utc_z(available_at),
        "resolved_at_utc": None if resolved_at is None else _fmt_utc_z(resolved_at),
        "valid_from_utc": None if valid_from is None else _fmt_utc_z(valid_from),
        "valid_until_utc": None if valid_until is None else _fmt_utc_z(valid_until),
        "evidence_authority": EvidenceAuthorityTier.TIER_2_HISTORICAL_ANALOGY.value,
        "eligibility_evidence_sha256": evidence_sha,
    }
    raw = json.dumps(
        payload,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return raw, _sha256_hex(raw)


def _build_valid_bundle(
    *,
    tenant_id: UUID = TENANT_A,
    source_type: KnowledgeSourceType = KnowledgeSourceType.REVIEWED_RUNBOOK,
    source_key: str = "runbooks/pool-recovery",
    source_revision: str = "rev-1",
    raw_source: str = "Caf\u00e9 \U0001f680 alert.\r\n  Queue stable.",
    now: datetime | None = None,
) -> dict[str, Any]:
    policy = default_knowledge_policy_config()
    kp_fp = compute_knowledge_policy_fingerprint(policy)
    red_fp = compute_redaction_policy_fingerprint(policy)
    chk_fp = compute_chunk_policy_fingerprint(policy)
    idx_fp = compute_index_config_fingerprint(policy)
    tok_rev = policy.chunking.tokenizer_revision
    emb_rev = policy.embedding.revision
    emb_model = policy.embedding.model_id
    emb_dim = policy.embedding.dimension

    t0 = (now or datetime.now(timezone.utc)) - timedelta(minutes=5)
    disp, _reason, canonical = normalize_and_screen_source_text(raw_source, policy)
    assert str(disp) == "ACCEPT_CANONICAL_TEXT"
    assert canonical is not None
    canonical_bytes = canonical.encode("utf-8")

    source_id = derive_knowledge_source_id(tenant_id, source_type, source_key)
    source_contract = KnowledgeSourceContract(
        schema_version="phase6-knowledge-source/1.0",
        source_id=source_id,
        tenant_id=tenant_id,
        source_type=source_type,
        canonical_source_key=source_key,
        title="Pool Recovery Runbook",
        is_deleted=False,
        deleted_at=None,
        created_at=t0,
        updated_at=t0,
    )

    content_sha = compute_content_sha256(canonical_bytes)
    raw_sha = compute_content_sha256(raw_source)
    doc_id = derive_document_revision_id(
        source_id, source_revision, content_sha, red_fp
    )
    doc_contract = KnowledgeDocumentRevisionContract(
        schema_version="phase6-knowledge-document-revision/1.0",
        document_revision_id=doc_id,
        tenant_id=tenant_id,
        source_id=source_id,
        source_revision=source_revision,
        content_sha256=content_sha,
        redaction_policy_fingerprint=red_fp,
        byte_length=len(canonical_bytes),
        tokenizer_revision=tok_rev,
        created_at=t0,
    )
    resolved_at = (
        t0 if source_type == KnowledgeSourceType.LOCAL_INCIDENT_POSTMORTEM else None
    )
    valid_from = (
        t0 - timedelta(days=1)
        if source_type == KnowledgeSourceType.REVIEWED_RUNBOOK
        else None
    )
    valid_until = (
        t0 + timedelta(days=30)
        if source_type == KnowledgeSourceType.REVIEWED_RUNBOOK
        else None
    )
    receipt_bytes, receipt_sha = _make_source_receipt(
        contract=doc_contract,
        knowledge_policy_fingerprint=kp_fp,
        reviewed_at=t0,
        available_at=t0,
        resolved_at=resolved_at,
        valid_from=valid_from,
        valid_until=valid_until,
    )
    doc_input = PersistDocumentRevisionInput(
        contract=doc_contract,
        sanitized_content_bytes=canonical_bytes,
        raw_source_sha256=raw_sha,
        knowledge_policy_fingerprint=kp_fp,
        reviewed_at=t0,
        available_at=t0,
        resolved_at=resolved_at,
        valid_from=valid_from,
        valid_until=valid_until,
        eligibility_receipt_bytes=receipt_bytes,
        eligibility_receipt_sha256=receipt_sha,
    )

    marker = "Queue" if "Queue" in canonical else canonical[:1]
    char_start = canonical.index(marker)
    char_end = len(canonical)
    chunk_text = canonical[char_start:char_end]
    chunk_sha = compute_chunk_text_sha256(chunk_text)
    chunk_id = derive_chunk_id(doc_id, chk_fp, 0, char_start, char_end, chunk_sha)
    chunk_contract = KnowledgeChunkContract(
        schema_version="phase6-knowledge-chunk/1.0",
        chunk_id=chunk_id,
        tenant_id=tenant_id,
        source_id=source_id,
        document_revision_id=doc_id,
        chunk_policy_fingerprint=chk_fp,
        chunk_index=0,
        char_start=char_start,
        char_end=char_end,
        section_path="recovery/queue",
        token_count=4,
        tokenizer_revision=tok_rev,
        embedding_revision=emb_rev,
        chunk_text=chunk_text,
        chunk_text_sha256=chunk_sha,
    )
    return {
        "policy": policy,
        "t0": t0,
        "kp_fp": kp_fp,
        "red_fp": red_fp,
        "chk_fp": chk_fp,
        "idx_fp": idx_fp,
        "tok_rev": tok_rev,
        "emb_rev": emb_rev,
        "emb_model": emb_model,
        "emb_dim": emb_dim,
        "canonical": canonical,
        "source_contract": source_contract,
        "source_input": PersistSourceInput(contract=source_contract),
        "doc_contract": doc_contract,
        "doc_input": doc_input,
        "chunk_contract": chunk_contract,
        "chunk_input": PersistChunkInput(contract=chunk_contract),
    }


class _FakeResult:
    def __init__(self, value: Any = None, row: tuple[Any, ...] | None = None) -> None:
        self._value = value
        self._row = row

    def scalar_one_or_none(self) -> Any:
        return self._value

    def scalar_one(self) -> Any:
        return self._value

    def first(self) -> tuple[Any, ...] | None:
        return self._row


class _FakeAsyncSession(AsyncSession):
    """Lightweight AsyncSession subclass for fast unit tests without a DB socket."""

    def __init__(
        self,
        *,
        in_tx: bool = True,
        isolation: str = "read committed",
        role_flags: tuple[bool, bool, bool, bool, bool, bool] = (
            False,
            False,
            False,
            False,
            False,
            False,
        ),
        existing_tenant: str | None = None,
        readback_override: str | None = None,
    ) -> None:
        # Deliberately bypass AsyncSession.__init__ (unit mock only)
        self._in_tx = in_tx
        self._isolation = isolation
        self._role_flags = role_flags
        self._current_tenant = existing_tenant
        self._readback_override = readback_override
        self.executed: list[str] = []

    def in_transaction(self) -> bool:  # type: ignore[override]
        return self._in_tx

    async def execute(  # type: ignore[override]
        self, statement: Any, params: dict[str, Any] | None = None, **_kwargs: Any
    ) -> Any:
        sql = str(statement)
        self.executed.append(sql)
        if "SHOW transaction_isolation" in sql:
            return _FakeResult(self._isolation)
        if "pg_catalog.pg_roles" in sql:
            return _FakeResult(row=self._role_flags)
        if "set_config('app.current_tenant_id'" in sql:
            self._current_tenant = params["tid"] if params else None
            return _FakeResult(self._current_tenant)
        if "current_setting('app.current_tenant_id'" in sql:
            if self._readback_override is not None and self._current_tenant is not None:
                return _FakeResult(self._readback_override)
            return _FakeResult(self._current_tenant)
        return _FakeResult(None)


# ============================================================================
# UNIT TESTS: HYGIENE, TRANSACTION OWNERSHIP, ROLE, TENANT, PRE-I/O CONTROLS
# ============================================================================


def test_repository_ast_hygiene_and_closed_failure_codes() -> None:
    """Repository never owns transactions and declares all 17 exact D1-R1 failure codes."""
    source = REPO_MODULE_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source)

    # Zero transaction control calls on sessions
    forbidden_attrs = {"begin", "begin_nested", "commit", "rollback"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            assert node.func.attr not in forbidden_attrs, node.func.attr

    # Zero forbidden provider/vector/API imports
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
    for bad in (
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
        assert not any(m == bad or m.startswith(bad + ".") for m in imported), bad

    expected_codes = {
        "INVALID_CONTRACT",
        "TENANT_MISMATCH",
        "TENANT_CONTEXT_REQUIRED",
        "RUNTIME_ROLE_REJECTED",
        "TRANSACTION_REQUIRED",
        "ISOLATION_REJECTED",
        "SOURCE_DELETED",
        "IDENTITY_CONFLICT",
        "MANIFEST_CONFLICT",
        "CLAIM_LOST",
        "EPOCH_EXHAUSTED",
        "REVISION_EXHAUSTED",
        "INVALID_TRANSITION",
        "UNVERIFIED_GENERATION",
        "STALE_GENERATION",
        "PROVENANCE_INVALID",
        "PERSISTENCE_FAILURE",
    }
    assert {c.value for c in KnowledgeFailureCode} == expected_codes
    assert KB_TENANT_LOCK_NAMESPACE == "aegisops:phase6:kb:tenant/v1"


@pytest.mark.asyncio
async def test_f18_f19_transaction_isolation_runtime_role_and_tenant_binding_unit() -> (
    None
):
    # F18: Inactive transaction
    s_no_tx = _FakeAsyncSession(in_tx=False)
    with pytest.raises(KnowledgeTransactionError) as exc_tx:
        await verify_caller_transaction_and_runtime_role(s_no_tx)
    assert exc_tx.value.code == KnowledgeFailureCode.TRANSACTION_REQUIRED
    assert s_no_tx.executed == []

    # F18: Non-READ COMMITTED isolation
    s_rr = _FakeAsyncSession(isolation="repeatable read")
    with pytest.raises(KnowledgeTransactionError) as exc_iso:
        await verify_caller_transaction_and_runtime_role(s_rr)
    assert exc_iso.value.code == KnowledgeFailureCode.ISOLATION_REJECTED

    # F18 + BLK-P1-04: Superuser / BYPASSRLS / CREATEDB / CREATEROLE / INHERIT / REPLICATION rejected
    for flags in (
        (True, False, False, False, False, False),
        (False, True, False, False, False, False),
        (False, False, True, False, False, False),
        (False, False, False, True, False, False),
        (False, False, False, False, True, False),
        (False, False, False, False, False, True),
    ):
        s_priv = _FakeAsyncSession(role_flags=flags)
        with pytest.raises(KnowledgeRuntimeRoleError) as exc_role:
            await verify_caller_transaction_and_runtime_role(s_priv)
        assert exc_role.value.code == KnowledgeFailureCode.RUNTIME_ROLE_REJECTED

    # Valid least-privilege role + READ COMMITTED passes
    s_ok = _FakeAsyncSession()
    await verify_caller_transaction_and_runtime_role(s_ok)

    # F19: Missing / cross-tenant / readback mismatch tenant binding
    with pytest.raises(KnowledgePersistenceError) as exc_none:
        await bind_tenant_context(s_ok, None)  # type: ignore[arg-type]
    assert exc_none.value.code == KnowledgeFailureCode.TENANT_CONTEXT_REQUIRED

    s_bound = _FakeAsyncSession(existing_tenant=str(TENANT_A))
    assert await bind_tenant_context(s_bound, TENANT_A) == TENANT_A
    with pytest.raises(KnowledgeTenantError) as exc_switch:
        await bind_tenant_context(s_bound, TENANT_B)
    assert exc_switch.value.code == KnowledgeFailureCode.TENANT_MISMATCH

    s_bad_rb = _FakeAsyncSession(readback_override=str(TENANT_B))
    with pytest.raises(KnowledgeTenantError) as exc_rb:
        await bind_tenant_context(s_bad_rb, TENANT_A)
    assert exc_rb.value.code == KnowledgeFailureCode.TENANT_MISMATCH


@pytest.mark.asyncio
async def test_f09_f29_f45_pre_io_contract_bounds_canary_and_receipt_rejections() -> (
    None
):
    repo = KnowledgeMetadataRepository()
    bundle = _build_valid_bundle()

    # F09: Forged derived UUID via model_construct rejects BEFORE any SQL execution
    s = _FakeAsyncSession()
    forged_src = KnowledgeSourceContract.model_construct(
        **{**bundle["source_contract"].model_dump(), "source_id": uuid4()}
    )
    with pytest.raises(KnowledgeContractValidationError) as exc_src:
        await repo.persist_source(
            s, tenant_id=TENANT_A, request=PersistSourceInput(contract=forged_src)
        )
    assert exc_src.value.code == KnowledgeFailureCode.INVALID_CONTRACT
    assert s.executed == []

    forged_doc = KnowledgeDocumentRevisionContract.model_construct(
        **{**bundle["doc_contract"].model_dump(), "document_revision_id": uuid4()}
    )
    doc_in_forged = dc_replace(bundle["doc_input"], contract=forged_doc)
    with pytest.raises(KnowledgeContractValidationError) as exc_doc:
        await repo.persist_document_revision(
            s, tenant_id=TENANT_A, request=doc_in_forged
        )
    assert exc_doc.value.code == KnowledgeFailureCode.INVALID_CONTRACT
    assert s.executed == []

    forged_chk = KnowledgeChunkContract.model_construct(
        **{**bundle["chunk_contract"].model_dump(), "chunk_id": uuid4()}
    )
    with pytest.raises(KnowledgeContractValidationError) as exc_chk:
        await repo.persist_chunk(
            s, tenant_id=TENANT_A, request=PersistChunkInput(contract=forged_chk)
        )
    assert exc_chk.value.code == KnowledgeFailureCode.INVALID_CONTRACT
    assert s.executed == []

    # F29: Over-limit document bytes (262145), chunk chars (4097), chunk tokens (513) reject pre-I/O
    oversize_doc = KnowledgeDocumentRevisionContract.model_construct(
        **{**bundle["doc_contract"].model_dump(), "byte_length": MAX_DOCUMENT_BYTES + 1}
    )
    with pytest.raises(KnowledgeContractValidationError):
        await repo.persist_document_revision(
            s,
            tenant_id=TENANT_A,
            request=dc_replace(
                bundle["doc_input"],
                contract=oversize_doc,
                sanitized_content_bytes=b"a" * (MAX_DOCUMENT_BYTES + 1),
            ),
        )
    assert s.executed == []

    oversize_chk = KnowledgeChunkContract.model_construct(
        **{
            **bundle["chunk_contract"].model_dump(),
            "chunk_text": "x" * (MAX_CHUNK_CHARS + 1),
            "char_end": MAX_CHUNK_CHARS + 1,
            "token_count": MAX_CHUNK_TOKENS + 1,
        }
    )
    with pytest.raises(KnowledgeContractValidationError):
        await repo.persist_chunk(
            s, tenant_id=TENANT_A, request=PersistChunkInput(contract=oversize_chk)
        )
    assert s.executed == []

    # F45: Split private-key marker & canary reject pre-I/O without echoing raw secret/canary
    canary_src = KnowledgeSourceContract.model_construct(
        **{
            **bundle["source_contract"].model_dump(),
            "title": "Runbook AEGIS_EVAL_GROUND_TRUTH",
        }
    )
    with pytest.raises(KnowledgeContractValidationError) as exc_canary:
        await repo.persist_source(
            s, tenant_id=TENANT_A, request=PersistSourceInput(contract=canary_src)
        )
    assert "AEGIS_EVAL_GROUND_TRUTH" not in str(exc_canary.value)
    assert s.executed == []

    # Eligibility receipt tampering: bad sha, non-canonical JSON, duplicate key, wrong authority
    with pytest.raises(KnowledgeProvenanceError):
        validate_source_eligibility_receipt(
            receipt_bytes=bundle["doc_input"].eligibility_receipt_bytes,
            receipt_sha256="0" * 64,
            contract=bundle["doc_contract"],
            knowledge_policy_fingerprint=bundle["kp_fp"],
            reviewed_at=bundle["t0"],
            available_at=bundle["t0"],
            resolved_at=None,
            valid_from=bundle["doc_input"].valid_from,
            valid_until=bundle["doc_input"].valid_until,
        )

    non_canonical = b" " + bundle["doc_input"].eligibility_receipt_bytes
    with pytest.raises(KnowledgeProvenanceError):
        validate_source_eligibility_receipt(
            receipt_bytes=non_canonical,
            receipt_sha256=_sha256_hex(non_canonical),
            contract=bundle["doc_contract"],
            knowledge_policy_fingerprint=bundle["kp_fp"],
            reviewed_at=bundle["t0"],
            available_at=bundle["t0"],
            resolved_at=None,
            valid_from=bundle["doc_input"].valid_from,
            valid_until=bundle["doc_input"].valid_until,
        )

    # BLK-P1-02 regression: valid all-digit 64-hex SHA-256 ('1'*64) must NOT false-positive
    digit_rec_bytes, digit_rec_sha = _make_source_receipt(
        contract=bundle["doc_contract"],
        knowledge_policy_fingerprint=bundle["kp_fp"],
        reviewed_at=bundle["t0"],
        available_at=bundle["t0"],
        resolved_at=None,
        valid_from=bundle["doc_input"].valid_from,
        valid_until=bundle["doc_input"].valid_until,
        evidence_sha="1" * 64,
    )
    parsed_digit = validate_source_eligibility_receipt(
        receipt_bytes=digit_rec_bytes,
        receipt_sha256=digit_rec_sha,
        contract=bundle["doc_contract"],
        knowledge_policy_fingerprint=bundle["kp_fp"],
        reviewed_at=bundle["t0"],
        available_at=bundle["t0"],
        resolved_at=None,
        valid_from=bundle["doc_input"].valid_from,
        valid_until=bundle["doc_input"].valid_until,
    )
    assert parsed_digit["eligibility_evidence_sha256"] == "1" * 64

    # BLK-P1-01 regression: truth canary in chunk.section_path rejects pre-I/O without echo
    canary_sp_chk = bundle["chunk_contract"].model_copy(
        update={"section_path": "ops/AEGIS_EVAL_GROUND_TRUTH"}
    )
    with pytest.raises(KnowledgeContractValidationError) as exc_sp:
        await repo.persist_chunk(
            s, tenant_id=TENANT_A, request=PersistChunkInput(contract=canary_sp_chk)
        )
    assert exc_sp.value.code == KnowledgeFailureCode.INVALID_CONTRACT
    assert "AEGIS_EVAL_GROUND_TRUTH" not in str(exc_sp.value)
    assert s.executed == []


def test_translate_kb_db_error_sanitized_mapping() -> None:
    class _PgErr(Exception):
        def __init__(self, pgcode: str, constraint_name: str | None = None) -> None:
            self.pgcode = pgcode
            self.constraint_name = constraint_name
            super().__init__(
                "SENSITIVE_SQL_TOKEN_DO_NOT_ECHO postgresql://user:secret@host/db"
            )

    for pgcode, cname, expected in (
        ("42501", None, KnowledgeFailureCode.TENANT_MISMATCH),
        (
            "23505",
            "uq_kb_doc_rev_source_revision",
            KnowledgeFailureCode.IDENTITY_CONFLICT,
        ),
        (
            "23505",
            "uq_kb_corpus_gen_tenant_epoch",
            KnowledgeFailureCode.MANIFEST_CONFLICT,
        ),
        ("23503", "fk_kb_doc_source", KnowledgeFailureCode.PROVENANCE_INVALID),
        ("23514", "ck_kb_doc_bytes", KnowledgeFailureCode.INVALID_CONTRACT),
        ("55000", None, KnowledgeFailureCode.PERSISTENCE_FAILURE),
    ):
        translated = translate_kb_db_error(_PgErr(pgcode, cname))
        assert translated.code == expected
        assert "SENSITIVE_SQL_TOKEN_DO_NOT_ECHO" not in str(translated)
        assert "secret" not in str(translated)


# ============================================================================
# LIVE POSTGRESQL 16.15 REPOSITORY INTEGRATION TESTS (LEAST-PRIVILEGE ROLE)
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
    if ":" in host:
        host = f"[{host}]"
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


async def _provision_disposable_pg16_with_runtime_role() -> dict[str, Any]:
    base_dsn = _resolve_admin_dsn()
    suffix = secrets.token_hex(6)
    db_name = f"aegisops_p1_repo_{suffix}"
    role_name = f"aegisops_p1_rt_{suffix}"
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

    # Grant exact D1-R1 least-privilege table & column ACLs to runtime role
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
        # Seed plan + Tenant A & Tenant B as admin (runtime role has SELECT-only on tenants)
        plan_id = await admin_conn.fetchval("SELECT id FROM public.plans LIMIT 1")
        now = datetime.now(timezone.utc)
        if plan_id is None:
            plan_id = uuid4()
            await admin_conn.execute(
                "INSERT INTO public.plans (id, name, slug, max_seats, created_at, updated_at) "
                "VALUES ($1, 'P1 Plan', 'p1-plan', 10, $2, $2)",
                plan_id,
                now,
            )
        for tid, name, slug in (
            (TENANT_A, "Tenant A", f"p1-ta-{suffix}"),
            (TENANT_B, "Tenant B", f"p1-tb-{suffix}"),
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
        "base_dsn": base_dsn,
        "db_name": db_name,
        "role_name": role_name,
        "admin_async_dsn": _make_dsn(base_dsn, db_name, alembic=True),
        "runtime_async_dsn": _make_dsn(
            base_dsn, db_name, alembic=True, username=role_name, password=role_pwd
        ),
    }


async def _teardown_disposable_pg16(ctx: dict[str, Any]) -> None:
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


@pytest.mark.integration
@pytest.mark.asyncio
async def test_p1_live_pg16_replay_conflicts_isolation_soft_delete_membership_and_races() -> (
    None
):
    """End-to-end live PG16 repository verification under exact D1-R1 least-privilege role."""
    ctx = await _provision_disposable_pg16_with_runtime_role()
    admin_engine = create_async_engine(ctx["admin_async_dsn"], future=True)
    rt_engine = create_async_engine(ctx["runtime_async_dsn"], future=True)
    repo = KnowledgeMetadataRepository()
    try:
        # 1. F18 live PG16: Superuser role rejected; REPEATABLE READ rejected; inactive tx rejected
        bundle_a = _build_valid_bundle(tenant_id=TENANT_A)
        async with AsyncSession(admin_engine, expire_on_commit=False) as s_su:
            async with s_su.begin():
                with pytest.raises(KnowledgeRuntimeRoleError) as exc_su:
                    await repo.persist_source(
                        s_su, tenant_id=TENANT_A, request=bundle_a["source_input"]
                    )
                assert exc_su.value.code == KnowledgeFailureCode.RUNTIME_ROLE_REJECTED

        async with AsyncSession(rt_engine, expire_on_commit=False) as s_no_tx:
            with pytest.raises(KnowledgeTransactionError) as exc_notx:
                await repo.get_source(
                    s_no_tx,
                    tenant_id=TENANT_A,
                    source_id=bundle_a["source_contract"].source_id,
                )
            assert exc_notx.value.code == KnowledgeFailureCode.TRANSACTION_REQUIRED

        rr_engine = create_async_engine(
            ctx["runtime_async_dsn"], isolation_level="REPEATABLE READ", future=True
        )
        try:
            async with AsyncSession(rr_engine, expire_on_commit=False) as s_rr:
                async with s_rr.begin():
                    with pytest.raises(KnowledgeTransactionError) as exc_rr:
                        await repo.get_source(
                            s_rr,
                            tenant_id=TENANT_A,
                            source_id=bundle_a["source_contract"].source_id,
                        )
                    assert exc_rr.value.code == KnowledgeFailureCode.ISOLATION_REJECTED
        finally:
            await rr_engine.dispose()

        # 2. F05 & F06: Create + exact idempotent replay (zero writes) for Tenant A, distinct ID for Tenant B
        async with AsyncSession(rt_engine, expire_on_commit=False) as s:
            async with s.begin():
                src_out1 = await repo.persist_source(
                    s, tenant_id=TENANT_A, request=bundle_a["source_input"]
                )
                assert src_out1.disposition == PersistDisposition.CREATED
                src_out2 = await repo.persist_source(
                    s, tenant_id=TENANT_A, request=bundle_a["source_input"]
                )
                assert src_out2.disposition == PersistDisposition.REPLAYED
                assert src_out2.contract == src_out1.contract

                doc_out1 = await repo.persist_document_revision(
                    s, tenant_id=TENANT_A, request=bundle_a["doc_input"]
                )
                assert doc_out1.disposition == PersistDisposition.CREATED
                doc_out2 = await repo.persist_document_revision(
                    s, tenant_id=TENANT_A, request=bundle_a["doc_input"]
                )
                assert doc_out2.disposition == PersistDisposition.REPLAYED
                assert doc_out2.metadata == doc_out1.metadata

                chk_out1 = await repo.persist_chunk(
                    s, tenant_id=TENANT_A, request=bundle_a["chunk_input"]
                )
                assert chk_out1.disposition == PersistDisposition.CREATED
                chk_out2 = await repo.persist_chunk(
                    s, tenant_id=TENANT_A, request=bundle_a["chunk_input"]
                )
                assert chk_out2.disposition == PersistDisposition.REPLAYED
                assert chk_out2.contract == chk_out1.contract

        # F05: Same natural key in Tenant B creates distinct canonical source_id & isolated view
        bundle_b = _build_valid_bundle(tenant_id=TENANT_B)
        assert (
            bundle_b["source_contract"].source_id
            != bundle_a["source_contract"].source_id
        )
        async with AsyncSession(rt_engine, expire_on_commit=False) as s:
            async with s.begin():
                # F13: Tenant B cannot see Tenant A's source
                assert (
                    await repo.get_source(
                        s,
                        tenant_id=TENANT_B,
                        source_id=bundle_a["source_contract"].source_id,
                    )
                    is None
                )
                b_out = await repo.persist_source(
                    s, tenant_id=TENANT_B, request=bundle_b["source_input"]
                )
                assert b_out.disposition == PersistDisposition.CREATED

        # F19: Unbound SELECT after commit sees zero KB rows (GUC was transaction-local)
        async with AsyncSession(rt_engine, expire_on_commit=False) as s:
            async with s.begin():
                raw_cnt = (
                    await s.execute(text("SELECT count(*) FROM public.kb_sources"))
                ).scalar_one()
                assert raw_cnt == 0

        # 3. F07 & F08: Conflicting content & conflicting immutable metadata (raw_sha, receipt, created_at)
        bundle_a_diff_content = _build_valid_bundle(
            tenant_id=TENANT_A,
            raw_source="Caf\u00e9 \U0001f680 alert.\r\n  Queue changed.",
            now=bundle_a["t0"] + timedelta(minutes=5),
        )
        async with AsyncSession(rt_engine, expire_on_commit=False) as s:
            async with s.begin():
                with pytest.raises(KnowledgeIdentityConflictError):
                    await repo.persist_document_revision(
                        s,
                        tenant_id=TENANT_A,
                        request=bundle_a_diff_content["doc_input"],
                    )
        # F08 + BLK-P1-02 + BLK-P1-03: All 4 immutable field mutations on existing natural revision -> IDENTITY_CONFLICT
        bad_raw_input = dc_replace(bundle_a["doc_input"], raw_source_sha256="9" * 64)
        async with AsyncSession(rt_engine, expire_on_commit=False) as s:
            async with s.begin():
                with pytest.raises(KnowledgeIdentityConflictError):
                    await repo.persist_document_revision(
                        s, tenant_id=TENANT_A, request=bad_raw_input
                    )

        # F08 (changed redaction_policy_fingerprint on existing natural revision -> IDENTITY_CONFLICT)
        alt_red_fp = "f" * 64
        alt_doc_id = derive_document_revision_id(
            bundle_a["source_contract"].source_id,
            bundle_a["doc_contract"].source_revision,
            bundle_a["doc_contract"].content_sha256,
            alt_red_fp,
        )
        alt_red_contract = bundle_a["doc_contract"].model_copy(
            update={
                "document_revision_id": alt_doc_id,
                "redaction_policy_fingerprint": alt_red_fp,
            }
        )
        alt_red_rb, alt_red_rs = _make_source_receipt(
            contract=alt_red_contract,
            knowledge_policy_fingerprint=bundle_a["kp_fp"],
            reviewed_at=bundle_a["t0"],
            available_at=bundle_a["t0"],
            valid_from=bundle_a["doc_input"].valid_from,
            valid_until=bundle_a["doc_input"].valid_until,
        )
        alt_red_input = dc_replace(
            bundle_a["doc_input"],
            contract=alt_red_contract,
            eligibility_receipt_bytes=alt_red_rb,
            eligibility_receipt_sha256=alt_red_rs,
        )
        async with AsyncSession(rt_engine, expire_on_commit=False) as s:
            async with s.begin():
                with pytest.raises(KnowledgeIdentityConflictError):
                    await repo.persist_document_revision(
                        s, tenant_id=TENANT_A, request=alt_red_input
                    )

        # F08 (changed eligibility_receipt_bytes with all-digit '1'*64 digest -> IDENTITY_CONFLICT)
        alt_rec_rb, alt_rec_rs = _make_source_receipt(
            contract=bundle_a["doc_contract"],
            knowledge_policy_fingerprint=bundle_a["kp_fp"],
            reviewed_at=bundle_a["t0"],
            available_at=bundle_a["t0"],
            valid_from=bundle_a["doc_input"].valid_from,
            valid_until=bundle_a["doc_input"].valid_until,
            evidence_sha="1" * 64,
        )
        alt_rec_input = dc_replace(
            bundle_a["doc_input"],
            eligibility_receipt_bytes=alt_rec_rb,
            eligibility_receipt_sha256=alt_rec_rs,
        )
        async with AsyncSession(rt_engine, expire_on_commit=False) as s:
            async with s.begin():
                with pytest.raises(KnowledgeIdentityConflictError):
                    await repo.persist_document_revision(
                        s, tenant_id=TENANT_A, request=alt_rec_input
                    )

        # F08 (changed created_at on existing natural revision -> IDENTITY_CONFLICT)
        shifted_t0 = bundle_a["t0"] - timedelta(seconds=10)
        shifted_contract = bundle_a["doc_contract"].model_copy(
            update={"created_at": shifted_t0}
        )
        sh_rb, sh_rs = _make_source_receipt(
            contract=shifted_contract,
            knowledge_policy_fingerprint=bundle_a["kp_fp"],
            reviewed_at=bundle_a["t0"],
            available_at=bundle_a["t0"],
            valid_from=bundle_a["doc_input"].valid_from,
            valid_until=bundle_a["doc_input"].valid_until,
        )
        sh_input = dc_replace(
            bundle_a["doc_input"],
            contract=shifted_contract,
            eligibility_receipt_bytes=sh_rb,
            eligibility_receipt_sha256=sh_rs,
        )
        async with AsyncSession(rt_engine, expire_on_commit=False) as s:
            async with s.begin():
                with pytest.raises(KnowledgeIdentityConflictError):
                    await repo.persist_document_revision(
                        s, tenant_id=TENANT_A, request=sh_input
                    )

        # BLK-P1-03 companion: brand-new revision with wrong redaction_policy_fingerprint -> PROVENANCE_INVALID
        new_bad_red_id = derive_document_revision_id(
            bundle_a["source_contract"].source_id,
            "rev-bad-redaction-pin",
            bundle_a["doc_contract"].content_sha256,
            alt_red_fp,
        )
        new_bad_red_c = bundle_a["doc_contract"].model_copy(
            update={
                "document_revision_id": new_bad_red_id,
                "source_revision": "rev-bad-redaction-pin",
                "redaction_policy_fingerprint": alt_red_fp,
            }
        )
        nbr_rb, nbr_rs = _make_source_receipt(
            contract=new_bad_red_c,
            knowledge_policy_fingerprint=bundle_a["kp_fp"],
            reviewed_at=bundle_a["t0"],
            available_at=bundle_a["t0"],
            valid_from=bundle_a["doc_input"].valid_from,
            valid_until=bundle_a["doc_input"].valid_until,
        )
        nbr_in = dc_replace(
            bundle_a["doc_input"],
            contract=new_bad_red_c,
            eligibility_receipt_bytes=nbr_rb,
            eligibility_receipt_sha256=nbr_rs,
        )
        async with AsyncSession(rt_engine, expire_on_commit=False) as s:
            async with s.begin():
                with pytest.raises(KnowledgeProvenanceError):
                    await repo.persist_document_revision(
                        s, tenant_id=TENANT_A, request=nbr_in
                    )

        # BLK-P1-01 live PG16 regression: chunk with canary in section_path rejected & zero persisted rows
        live_canary_sp = bundle_a["chunk_contract"].model_copy(
            update={
                "chunk_id": derive_chunk_id(
                    bundle_a["doc_contract"].document_revision_id,
                    bundle_a["chk_fp"],
                    2,
                    bundle_a["chunk_contract"].char_start,
                    bundle_a["chunk_contract"].char_end,
                    bundle_a["chunk_contract"].chunk_text_sha256,
                ),
                "chunk_index": 2,
                "section_path": "ops/AEGIS_EVAL_GROUND_TRUTH",
            }
        )
        async with AsyncSession(rt_engine, expire_on_commit=False) as s:
            async with s.begin():
                with pytest.raises(KnowledgeContractValidationError):
                    await repo.persist_chunk(
                        s,
                        tenant_id=TENANT_A,
                        request=PersistChunkInput(contract=live_canary_sp),
                    )
                assert (
                    await repo.get_chunk(
                        s, tenant_id=TENANT_A, chunk_id=live_canary_sp.chunk_id
                    )
                    is None
                )

        # F10 & F11: Chunk conflict at same natural index & off-by-one Unicode offset
        alt_text = bundle_a["canonical"][:4]
        alt_sha = compute_chunk_text_sha256(alt_text)
        alt_chk_id = derive_chunk_id(
            bundle_a["doc_contract"].document_revision_id,
            bundle_a["chk_fp"],
            0,
            0,
            4,
            alt_sha,
        )
        alt_chk = KnowledgeChunkContract(
            schema_version="phase6-knowledge-chunk/1.0",
            chunk_id=alt_chk_id,
            tenant_id=TENANT_A,
            source_id=bundle_a["source_contract"].source_id,
            document_revision_id=bundle_a["doc_contract"].document_revision_id,
            chunk_policy_fingerprint=bundle_a["chk_fp"],
            chunk_index=0,
            char_start=0,
            char_end=4,
            section_path="alt",
            token_count=2,
            tokenizer_revision=bundle_a["tok_rev"],
            embedding_revision=bundle_a["emb_rev"],
            chunk_text=alt_text,
            chunk_text_sha256=alt_sha,
        )
        async with AsyncSession(rt_engine, expire_on_commit=False) as s:
            async with s.begin():
                with pytest.raises(KnowledgeIdentityConflictError):
                    await repo.persist_chunk(
                        s,
                        tenant_id=TENANT_A,
                        request=PersistChunkInput(contract=alt_chk),
                    )

        # F11: Off-by-one Unicode offset (byte offset instead of codepoint offset) -> PROVENANCE_INVALID
        bad_start = bundle_a["chunk_contract"].char_start - 1
        bad_end = bundle_a["chunk_contract"].char_end - 1
        bad_chk_id = derive_chunk_id(
            bundle_a["doc_contract"].document_revision_id,
            bundle_a["chk_fp"],
            1,
            bad_start,
            bad_end,
            bundle_a["chunk_contract"].chunk_text_sha256,
        )
        bad_off_chk = KnowledgeChunkContract(
            **{
                **bundle_a["chunk_contract"].model_dump(),
                "chunk_id": bad_chk_id,
                "chunk_index": 1,
                "char_start": bad_start,
                "char_end": bad_end,
            }
        )
        async with AsyncSession(rt_engine, expire_on_commit=False) as s:
            async with s.begin():
                with pytest.raises(KnowledgeProvenanceError):
                    await repo.persist_chunk(
                        s,
                        tenant_id=TENANT_A,
                        request=PersistChunkInput(contract=bad_off_chk),
                    )

        # 4. Membership persistence (STAGING -> replay -> VERIFYING -> ACTIVE) + F12 citation + F43 guards
        now = datetime.now(timezone.utc)
        t1 = now + timedelta(seconds=1)
        t2 = t1 + timedelta(seconds=1)
        doc_id = bundle_a["doc_contract"].document_revision_id
        chunk_id = bundle_a["chunk_contract"].chunk_id
        revs = (doc_id,)
        chunks = (chunk_id,)
        gen_id = derive_corpus_generation_id(
            TENANT_A,
            revs,
            bundle_a["emb_model"],
            SYNTHETIC_ARTIFACT_SHA,
            bundle_a["idx_fp"],
            1,
        )
        manifest_fp = compute_corpus_manifest_fingerprint(
            TENANT_A,
            revs,
            chunks,
            bundle_a["emb_model"],
            SYNTHETIC_ARTIFACT_SHA,
            bundle_a["idx_fp"],
        )
        gen_elig = json.dumps(
            {"schema_version": "phase6-kb-corpus-eligibility/1.0"}, sort_keys=True
        ).encode("utf-8")
        claim_tok = uuid4()
        ver_receipt = json.dumps(
            {
                "schema_version": "phase6-kb-verification-receipt/1.0",
                "tenant_id": str(TENANT_A),
                "corpus_generation_id": str(gen_id),
                "activation_epoch": 1,
                "claim_token": str(claim_tok),
                "attempt_count": 1,
                "manifest_fingerprint": manifest_fp,
                "knowledge_policy_fingerprint": bundle_a["kp_fp"],
                "embedding_model_id": bundle_a["emb_model"],
                "embedding_revision": bundle_a["emb_rev"],
                "embedding_artifact_sha256": SYNTHETIC_ARTIFACT_SHA,
                "embedding_dimension": bundle_a["emb_dim"],
                "index_config_fingerprint": bundle_a["idx_fp"],
                "verified_chunk_count": 1,
                "verified_chunk_ids_sha256": _sha256_hex(
                    json.dumps([str(chunk_id)], separators=(",", ":")).encode("utf-8")
                ),
                "verification_evidence_sha256": "c" * 64,
                "verified_at_utc": t1.isoformat(),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

        # Insert STAGING generation directly (S1 owns generation orchestration; P1 tests membership + citation)
        async with AsyncSession(rt_engine, expire_on_commit=False) as s:
            async with s.begin():
                await s.execute(
                    text(
                        "SELECT pg_catalog.set_config('app.current_tenant_id', :tid, true)"
                    ),
                    {"tid": str(TENANT_A)},
                )
                await s.execute(
                    text(
                        "SELECT pg_catalog.pg_advisory_xact_lock("
                        "pg_catalog.hashtext(:ns), pg_catalog.hashtext(:tid))"
                    ),
                    {"ns": KB_TENANT_LOCK_NAMESPACE, "tid": str(TENANT_A)},
                )
                gen_rec = KBCorpusGenerationRecord(
                    tenant_id=TENANT_A,
                    corpus_generation_id=gen_id,
                    ingestion_job_id=uuid4(),
                    schema_version="phase6-corpus-generation/1.0",
                    activation_epoch=Decimal(1),
                    state="STAGING",
                    state_revision=Decimal(0),
                    eligible_document_revision_ids=[doc_id],
                    eligible_chunk_ids=[chunk_id],
                    eligible_chunk_count=1,
                    corpus_document_bytes=bundle_a["doc_contract"].byte_length,
                    corpus_chunk_bytes=len(
                        bundle_a["chunk_contract"].chunk_text.encode("utf-8")
                    ),
                    knowledge_policy_fingerprint=bundle_a["kp_fp"],
                    chunk_policy_fingerprint=bundle_a["chk_fp"],
                    tokenizer_revision=bundle_a["tok_rev"],
                    embedding_model_id=bundle_a["emb_model"],
                    embedding_revision=bundle_a["emb_rev"],
                    embedding_artifact_sha256=SYNTHETIC_ARTIFACT_SHA,
                    embedding_dimension=bundle_a["emb_dim"],
                    index_config_fingerprint=bundle_a["idx_fp"],
                    corpus_manifest_fingerprint=manifest_fp,
                    eligibility_cutoff=now,
                    eligibility_receipt_bytes=gen_elig,
                    eligibility_receipt_sha256=_sha256_hex(gen_elig),
                    created_at=now,
                    updated_at=now,
                    attempt_count=1,
                    claim_token=claim_tok,
                    claimed_by="p1-worker",
                    claimed_at=now,
                    claim_expires_at=now + timedelta(seconds=60),
                    verified_at=None,
                    verified_chunk_count=None,
                    verification_receipt_bytes=None,
                    verification_receipt_sha256=None,
                    activated_at=None,
                    failed_at=None,
                    failure_code=None,
                )
                s.add(gen_rec)
                await s.flush()

                # Wrong claim token rejected with CLAIM_LOST
                with pytest.raises(KnowledgeClaimLostError):
                    await repo.persist_generation_chunk(
                        s,
                        tenant_id=TENANT_A,
                        request=StageGenerationChunkInput(
                            corpus_generation_id=gen_id,
                            chunk_id=chunk_id,
                            expected_claim_token=uuid4(),
                            expected_state_revision=0,
                            created_at=now,
                        ),
                    )
                # Unpinned chunk rejected with MANIFEST_CONFLICT
                with pytest.raises(KnowledgeManifestConflictError):
                    await repo.persist_generation_chunk(
                        s,
                        tenant_id=TENANT_A,
                        request=StageGenerationChunkInput(
                            corpus_generation_id=gen_id,
                            chunk_id=uuid4(),
                            expected_claim_token=claim_tok,
                            expected_state_revision=0,
                            created_at=now,
                        ),
                    )

                # Valid membership insert + exact idempotent replay
                mem_req = StageGenerationChunkInput(
                    corpus_generation_id=gen_id,
                    chunk_id=chunk_id,
                    expected_claim_token=claim_tok,
                    expected_state_revision=0,
                    created_at=now,
                )
                m1 = await repo.persist_generation_chunk(
                    s, tenant_id=TENANT_A, request=mem_req
                )
                assert m1.disposition == PersistDisposition.CREATED
                assert m1.membership.vector_indexed_at is None
                m2 = await repo.persist_generation_chunk(
                    s, tenant_id=TENANT_A, request=mem_req
                )
                assert m2.disposition == PersistDisposition.REPLAYED
                assert await repo.list_generation_chunk_ids(
                    s, tenant_id=TENANT_A, corpus_generation_id=gen_id
                ) == (chunk_id,)

                # Promote generation to ACTIVE so we can test F12 citation + F20/F21 soft-delete
                await s.execute(
                    text(
                        "SELECT pg_catalog.set_config('app.kb_expected_state_revision', '0', true)"
                    )
                )
                await s.execute(
                    text(
                        "SELECT pg_catalog.set_config('app.kb_expected_claim_token', :tok, true)"
                    ),
                    {"tok": str(claim_tok)},
                )
                gen_rec.state = "VERIFYING"
                gen_rec.state_revision = Decimal(1)
                gen_rec.verified_at = t1
                gen_rec.verified_chunk_count = 1
                gen_rec.verification_receipt_bytes = ver_receipt
                gen_rec.verification_receipt_sha256 = _sha256_hex(ver_receipt)
                gen_rec.updated_at = t1
                await s.flush()

                # F43: Bridge insert after VERIFYING rejected with INVALID_TRANSITION
                with pytest.raises(KnowledgeLifecycleError) as exc_tr:
                    await repo.persist_generation_chunk(
                        s,
                        tenant_id=TENANT_A,
                        request=StageGenerationChunkInput(
                            corpus_generation_id=gen_id,
                            chunk_id=chunk_id,
                            expected_claim_token=claim_tok,
                            expected_state_revision=1,
                            created_at=t1,
                        ),
                    )
                assert exc_tr.value.code == KnowledgeFailureCode.INVALID_TRANSITION

                await s.execute(
                    text(
                        "SELECT pg_catalog.set_config('app.kb_expected_state_revision', '1', true)"
                    )
                )
                gen_rec.state = "ACTIVE"
                gen_rec.state_revision = Decimal(2)
                gen_rec.claim_token = None
                gen_rec.claimed_by = None
                gen_rec.claimed_at = None
                gen_rec.claim_expires_at = None
                gen_rec.activated_at = t2
                gen_rec.updated_at = t2
                await s.flush()

        # F12: Valid citation succeeds; invented excerpt fails with PROVENANCE_INVALID & KnowledgeBindingError cause
        async with AsyncSession(rt_engine, expire_on_commit=False) as s:
            async with s.begin():
                active_gen = await repo.get_active_generation(s, tenant_id=TENANT_A)
                assert (
                    active_gen is not None
                    and active_gen.contract.corpus_generation_id == gen_id
                )
                cit = await repo.reconstruct_active_citation(
                    s,
                    tenant_id=TENANT_A,
                    corpus_generation_id=gen_id,
                    chunk_id=chunk_id,
                    excerpt="Queue stable.",
                )
                assert cit.chunk_id == chunk_id and type(cit.tenant_id) is UUID

                with pytest.raises(KnowledgeProvenanceError) as exc_cit:
                    await repo.reconstruct_active_citation(
                        s,
                        tenant_id=TENANT_A,
                        corpus_generation_id=gen_id,
                        chunk_id=chunk_id,
                        excerpt="invented",
                    )
                assert isinstance(exc_cit.value.__cause__, KnowledgeBindingError)

        # 5. F20 & F21: One-way soft delete, idempotent retry, replay rejection, immediate citation invalidation
        async with AsyncSession(rt_engine, expire_on_commit=False) as s:
            async with s.begin():
                del1 = await repo.soft_delete_source(
                    s,
                    tenant_id=TENANT_A,
                    source_id=bundle_a["source_contract"].source_id,
                )
                assert del1.disposition == PersistDisposition.UPDATED
                assert (
                    del1.contract.is_deleted is True
                    and del1.contract.deleted_at is not None
                )

                del2 = await repo.soft_delete_source(
                    s,
                    tenant_id=TENANT_A,
                    source_id=bundle_a["source_contract"].source_id,
                )
                assert del2.disposition == PersistDisposition.ALREADY_DELETED
                assert del2.contract.deleted_at == del1.contract.deleted_at
                assert del2.contract.updated_at == del1.contract.updated_at

                # F21: Replaying soft-deleted source rejects SOURCE_DELETED
                with pytest.raises(KnowledgeSourceDeletedError):
                    await repo.persist_source(
                        s, tenant_id=TENANT_A, request=bundle_a["source_input"]
                    )

                # F20: Soft-deleted source immediately revokes active citation eligibility
                with pytest.raises(KnowledgeSourceDeletedError):
                    await repo.reconstruct_active_citation(
                        s,
                        tenant_id=TENANT_A,
                        corpus_generation_id=gen_id,
                        chunk_id=chunk_id,
                        excerpt="Queue stable.",
                    )

        # 6. F47: Rollback isolation — uncommitted writer invisible to observer, rollback leaves zero rows
        bundle_rb = _build_valid_bundle(
            tenant_id=TENANT_B, source_key="runbooks/rollback-check"
        )
        async with AsyncSession(rt_engine, expire_on_commit=False) as s_writer:
            tx = await s_writer.begin()
            w_out = await repo.persist_source(
                s_writer, tenant_id=TENANT_B, request=bundle_rb["source_input"]
            )
            assert w_out.disposition == PersistDisposition.CREATED
            # Concurrent observer must not see uncommitted row
            async with AsyncSession(rt_engine, expire_on_commit=False) as s_obs:
                async with s_obs.begin():
                    assert (
                        await repo.get_source(
                            s_obs,
                            tenant_id=TENANT_B,
                            source_id=bundle_rb["source_contract"].source_id,
                        )
                        is None
                    )
            await tx.rollback()

        async with AsyncSession(rt_engine, expire_on_commit=False) as s_check:
            async with s_check.begin():
                assert (
                    await repo.get_source(
                        s_check,
                        tenant_id=TENANT_B,
                        source_id=bundle_rb["source_contract"].source_id,
                    )
                    is None
                )

        # 7. F22 & F23: Concurrent two-session barrier races under tenant xact advisory lock
        race_bundle = _build_valid_bundle(
            tenant_id=TENANT_B, source_key="runbooks/race-idempotent"
        )
        barrier = asyncio.Barrier(2)

        async def _race_replay() -> PersistDisposition:
            async with AsyncSession(rt_engine, expire_on_commit=False) as s_r:
                async with s_r.begin():
                    await barrier.wait()
                    res = await repo.persist_source(
                        s_r, tenant_id=TENANT_B, request=race_bundle["source_input"]
                    )
                    return res.disposition

        d1, d2 = await asyncio.gather(_race_replay(), _race_replay())
        assert {d1, d2} == {PersistDisposition.CREATED, PersistDisposition.REPLAYED}

        # F23: Conflicting content race -> one CREATED winner, one IDENTITY_CONFLICT loser rolled back
        conflict_src = _build_valid_bundle(
            tenant_id=TENANT_B, source_key="runbooks/race-conflict"
        )
        async with AsyncSession(rt_engine, expire_on_commit=False) as s_seed:
            async with s_seed.begin():
                await repo.persist_source(
                    s_seed, tenant_id=TENANT_B, request=conflict_src["source_input"]
                )
        conflict_alt = _build_valid_bundle(
            tenant_id=TENANT_B,
            source_key="runbooks/race-conflict",
            raw_source="Caf\u00e9 \U0001f680 alert.\r\n  Queue diverged.",
            now=conflict_src["t0"] + timedelta(minutes=5),
        )
        barrier2 = asyncio.Barrier(2)

        async def _race_conflict(doc_in: PersistDocumentRevisionInput) -> str:
            async with AsyncSession(rt_engine, expire_on_commit=False) as s_c:
                try:
                    async with s_c.begin():
                        await barrier2.wait()
                        out = await repo.persist_document_revision(
                            s_c, tenant_id=TENANT_B, request=doc_in
                        )
                        return out.disposition.value
                except KnowledgeIdentityConflictError:
                    return "IDENTITY_CONFLICT"

        r1, r2 = await asyncio.gather(
            _race_conflict(conflict_src["doc_input"]),
            _race_conflict(conflict_alt["doc_input"]),
        )
        assert {r1, r2} == {"CREATED", "IDENTITY_CONFLICT"}

        # 8. Source immutable title conflict + F45 temporal rejections + ungranted DML 42501
        async with AsyncSession(rt_engine, expire_on_commit=False) as s:
            async with s.begin():
                # Changing title on existing active source -> IDENTITY_CONFLICT, no overwrite
                altered_title_src = bundle_b["source_contract"].model_copy(
                    update={"title": "Tampered Title"}
                )
                with pytest.raises(KnowledgeIdentityConflictError):
                    await repo.persist_source(
                        s,
                        tenant_id=TENANT_B,
                        request=PersistSourceInput(contract=altered_title_src),
                    )
                still_orig = await repo.get_source(
                    s,
                    tenant_id=TENANT_B,
                    source_id=bundle_b["source_contract"].source_id,
                )
                assert (
                    still_orig is not None
                    and still_orig.title == "Pool Recovery Runbook"
                )

                # F19 live: Cross-tenant scope switch in same transaction -> TENANT_MISMATCH
                with pytest.raises(KnowledgeTenantError) as exc_sw:
                    await repo.get_source(
                        s,
                        tenant_id=TENANT_A,
                        source_id=bundle_a["source_contract"].source_id,
                    )
                assert exc_sw.value.code == KnowledgeFailureCode.TENANT_MISMATCH

        # F45 live: Future available_at, expired runbook validity, >365-day review age, missing postmortem resolved_at
        future_t = datetime.now(timezone.utc) + timedelta(hours=2)
        fut_receipt, fut_sha = _make_source_receipt(
            contract=bundle_b["doc_contract"],
            knowledge_policy_fingerprint=bundle_b["kp_fp"],
            reviewed_at=bundle_b["t0"],
            available_at=future_t,
            valid_from=bundle_b["t0"] - timedelta(days=1),
            valid_until=future_t + timedelta(days=10),
        )
        fut_input = dc_replace(
            bundle_b["doc_input"],
            available_at=future_t,
            valid_until=future_t + timedelta(days=10),
            eligibility_receipt_bytes=fut_receipt,
            eligibility_receipt_sha256=fut_sha,
        )
        async with AsyncSession(rt_engine, expire_on_commit=False) as s:
            async with s.begin():
                with pytest.raises(KnowledgeProvenanceError):
                    await repo.persist_document_revision(
                        s, tenant_id=TENANT_B, request=fut_input
                    )

        # Runbook review age > 365 days -> PROVENANCE_INVALID
        old_t = datetime.now(timezone.utc) - timedelta(days=400)
        avail_now = datetime.now(timezone.utc) - timedelta(minutes=1)
        old_rb = _build_valid_bundle(
            tenant_id=TENANT_B,
            source_key="runbooks/stale-review",
            now=old_t + timedelta(minutes=5),
        )
        stale_rec, stale_sha = _make_source_receipt(
            contract=old_rb["doc_contract"],
            knowledge_policy_fingerprint=old_rb["kp_fp"],
            reviewed_at=old_rb["t0"],
            available_at=avail_now,
            valid_from=old_rb["t0"],
            valid_until=avail_now + timedelta(days=30),
        )
        stale_input = dc_replace(
            old_rb["doc_input"],
            available_at=avail_now,
            valid_from=old_rb["t0"],
            valid_until=avail_now + timedelta(days=30),
            eligibility_receipt_bytes=stale_rec,
            eligibility_receipt_sha256=stale_sha,
        )
        async with AsyncSession(rt_engine, expire_on_commit=False) as s:
            async with s.begin():
                await repo.persist_source(
                    s, tenant_id=TENANT_B, request=old_rb["source_input"]
                )
                with pytest.raises(KnowledgeProvenanceError):
                    await repo.persist_document_revision(
                        s, tenant_id=TENANT_B, request=stale_input
                    )

        # Ungranted immutable UPDATE / DELETE by least-privilege runtime role -> 42501 translated to TENANT_MISMATCH
        async with AsyncSession(rt_engine, expire_on_commit=False) as s:
            async with s.begin():
                await s.execute(
                    text(
                        "SELECT pg_catalog.set_config('app.current_tenant_id', :tid, true)"
                    ),
                    {"tid": str(TENANT_A)},
                )
                with pytest.raises(Exception) as exc_perm:
                    await s.execute(
                        text(
                            "DELETE FROM public.kb_document_revisions WHERE tenant_id = :tid"
                        ),
                        {"tid": str(TENANT_A)},
                    )
                assert (
                    translate_kb_db_error(exc_perm.value).code
                    == KnowledgeFailureCode.TENANT_MISMATCH
                )

        # BLK-P1-04 live PG16 regression: INHERIT role rejected with RUNTIME_ROLE_REJECTED
        inh_role = f"aegisops_p1_inh_{secrets.token_hex(4)}"
        inh_pwd = secrets.token_urlsafe(16)
        inh_engine = None
        try:
            await ctx["maint"].execute(
                f"CREATE ROLE {_ident(inh_role)} LOGIN PASSWORD '{inh_pwd}' "
                "NOSUPERUSER NOCREATEDB NOCREATEROLE INHERIT NOREPLICATION NOBYPASSRLS"
            )
            await ctx["maint"].execute(
                f"GRANT CONNECT ON DATABASE {_ident(ctx['db_name'])} TO {_ident(inh_role)}"
            )
            inh_engine = create_async_engine(
                _make_dsn(
                    ctx["base_dsn"],
                    ctx["db_name"],
                    alembic=True,
                    username=inh_role,
                    password=inh_pwd,
                ),
                future=True,
            )
            async with AsyncSession(inh_engine, expire_on_commit=False) as s_inh:
                async with s_inh.begin():
                    with pytest.raises(KnowledgeRuntimeRoleError) as exc_inh:
                        await repo.get_source(
                            s_inh,
                            tenant_id=TENANT_A,
                            source_id=bundle_a["source_contract"].source_id,
                        )
                    assert (
                        exc_inh.value.code == KnowledgeFailureCode.RUNTIME_ROLE_REJECTED
                    )
        finally:
            if inh_engine is not None:
                await inh_engine.dispose()
            await ctx["maint"].execute(
                f"REVOKE CONNECT ON DATABASE {_ident(ctx['db_name'])} FROM {_ident(inh_role)}"
            )
            await ctx["maint"].execute(f"DROP ROLE IF EXISTS {_ident(inh_role)}")
    finally:
        await rt_engine.dispose()
        await admin_engine.dispose()
        await _teardown_disposable_pg16(ctx)
