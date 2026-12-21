"""Pure deterministic knowledge identities and content digests (Layer 0 leaf).

Implements Task 6.2-C1 (K-ID-01, K-ID-02) per frozen Task 6.2-A1-R1 and
Task 6.1-D1-R1 (`02_semantic_identity_specification.json`):
1. Strictly leaf-level pure module: zero imports from `app.knowledge.contracts`,
   `app.agents.*`, database, Milvus, embedding, LLM, or network libraries.
2. Owns the 3 Knowledge UUIDv5 namespaces (disjoint from the 4 Agent/Phase 7
   namespaces and all 4 frozen Phase 5 RCA namespaces).
3. Enforces strict Python type guards (rejects bool-as-int, non-UUIDs, non-64-hex
   digests, duplicate/unsorted IDs, reversed offsets) before hashing.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Sequence
from typing import Any
from uuid import NAMESPACE_DNS, UUID, uuid5

from app.correlation.blast_radius import _canonical_bytes

MAX_IDENTITY_PROJECTION_BYTES = 2 * 1024 * 1024
MAX_UINT64 = (1 << 64) - 1
MAX_CHUNK_INDEX = 100_000
MAX_ELIGIBLE_REVISIONS = 10_000
MAX_ELIGIBLE_CHUNKS = 1_000_000

KNOWLEDGE_SOURCE_NAMESPACE: UUID = uuid5(
    NAMESPACE_DNS, "aegisops.phase6.knowledge-source/v1"
)
KNOWLEDGE_CHUNK_NAMESPACE: UUID = uuid5(
    NAMESPACE_DNS, "aegisops.phase6.knowledge-chunk/v1"
)
CORPUS_GENERATION_NAMESPACE: UUID = uuid5(
    NAMESPACE_DNS, "aegisops.phase6.corpus-generation/v1"
)

VALID_KNOWLEDGE_SOURCE_TYPES: frozenset[str] = frozenset(
    {
        "local_incident_postmortem",
        "reviewed_runbook",
        "sanitized_operational_note",
    }
)

_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$")
_FINGERPRINT_RE = re.compile(r"^[0-9a-f]{64}$")


class KnowledgeContractError(ValueError):
    """Base error for Phase 6 knowledge and retrieval contract violations."""


class KnowledgeIdentityError(KnowledgeContractError):
    """Invalid input to deterministic knowledge identity or digest derivation."""


def _require_uuid(value: Any, label: str) -> str:
    if type(value) is not UUID:
        raise KnowledgeIdentityError(f"{label} must be a strict UUID")
    return str(value)


def _require_identifier(value: Any, label: str) -> str:
    if not isinstance(value, str):
        raise KnowledgeIdentityError(f"{label} must be a string")
    if value != value.strip() or _IDENTIFIER_RE.fullmatch(value) is None:
        raise KnowledgeIdentityError(f"{label} must be a valid canonical identifier")
    return str(value)


def _require_fingerprint(value: Any, label: str) -> str:
    if type(value) is not str:  # noqa: E721
        raise KnowledgeIdentityError(f"{label} must be a strict string")
    if _FINGERPRINT_RE.fullmatch(value) is None:
        raise KnowledgeIdentityError(f"{label} must be a 64-char lowercase hex SHA-256")
    return value


def _require_strict_int(
    value: Any, label: str, *, minimum: int, maximum: int
) -> int:
    if type(value) is not int:  # noqa: E721
        raise KnowledgeIdentityError(f"{label} must be a strict int (not bool)")
    if value < minimum or value > maximum:
        raise KnowledgeIdentityError(
            f"{label} must be between {minimum} and {maximum}"
        )
    return value


def _require_unique_sorted_uuids(
    values: Any, label: str, *, max_length: int
) -> list[str]:
    if not isinstance(values, tuple):
        raise KnowledgeIdentityError(f"{label} must be a tuple of UUIDs")
    if len(values) > max_length:
        raise KnowledgeIdentityError(f"{label} exceeds maximum length {max_length}")
    rendered = [_require_uuid(item, f"{label}[]") for item in values]
    if len(rendered) != len(set(rendered)):
        raise KnowledgeIdentityError(f"{label} must not contain duplicate UUIDs")
    return sorted(rendered)


def _derive_uuid5(namespace: UUID, projection: dict[str, Any]) -> UUID:
    try:
        canonical = _canonical_bytes(projection, MAX_IDENTITY_PROJECTION_BYTES)
        digest = hashlib.sha256(canonical).hexdigest()
        return uuid5(namespace, digest)
    except KnowledgeIdentityError:
        raise
    except Exception as exc:
        raise KnowledgeIdentityError("Failed to derive deterministic knowledge ID") from exc


def compute_content_sha256(sanitized_content: bytes | str) -> str:
    """Compute canonical 64-char lowercase hex SHA-256 over sanitized document content."""
    if type(sanitized_content) is bytes:  # noqa: E721
        raw = sanitized_content
    elif type(sanitized_content) is str:  # noqa: E721
        raw = sanitized_content.encode("utf-8")
    else:
        raise KnowledgeIdentityError("sanitized_content must be strict bytes or str")
    if len(raw) == 0:
        raise KnowledgeIdentityError("sanitized_content must be non-empty")
    return hashlib.sha256(raw).hexdigest()


def compute_chunk_text_sha256(chunk_text: str) -> str:
    """Compute canonical 64-char lowercase hex SHA-256 over chunk text."""
    if type(chunk_text) is not str:  # noqa: E721
        raise KnowledgeIdentityError("chunk_text must be a strict str")
    if len(chunk_text) == 0:
        raise KnowledgeIdentityError("chunk_text must be non-empty")
    return hashlib.sha256(chunk_text.encode("utf-8")).hexdigest()


def derive_knowledge_source_id(
    tenant_id: UUID,
    source_type: str,
    canonical_source_key: str,
) -> UUID:
    """Derive UUIDv5(KNOWLEDGE_SOURCE_NAMESPACE, sha256(tenant_id, source_type, key))."""
    tid = _require_uuid(tenant_id, "tenant_id")
    if not isinstance(source_type, str) or str(source_type) not in VALID_KNOWLEDGE_SOURCE_TYPES:
        raise KnowledgeIdentityError("source_type must be an approved knowledge source type")
    key = _require_identifier(canonical_source_key, "canonical_source_key")
    return _derive_uuid5(
        KNOWLEDGE_SOURCE_NAMESPACE,
        {
            "canonical_source_key": key,
            "source_type": str(source_type),
            "tenant_id": tid,
        },
    )


def derive_document_revision_id(
    source_id: UUID,
    source_revision: str,
    content_sha256: str,
    redaction_policy_fingerprint: str,
) -> UUID:
    """Derive UUIDv5(KNOWLEDGE_SOURCE_NAMESPACE, sha256(source_id, revision, hashes))."""
    sid = _require_uuid(source_id, "source_id")
    rev = _require_identifier(source_revision, "source_revision")
    c_hash = _require_fingerprint(content_sha256, "content_sha256")
    r_fp = _require_fingerprint(
        redaction_policy_fingerprint, "redaction_policy_fingerprint"
    )
    return _derive_uuid5(
        KNOWLEDGE_SOURCE_NAMESPACE,
        {
            "content_sha256": c_hash,
            "redaction_policy_fingerprint": r_fp,
            "source_id": sid,
            "source_revision": rev,
        },
    )


def derive_chunk_id(
    document_revision_id: UUID,
    chunk_policy_fingerprint: str,
    chunk_index: int,
    char_start: int,
    char_end: int,
    chunk_text_sha256: str,
) -> UUID:
    """Derive UUIDv5(KNOWLEDGE_CHUNK_NAMESPACE, sha256(doc_rev, policy, offsets, hash))."""
    doc_rev = _require_uuid(document_revision_id, "document_revision_id")
    cp_fp = _require_fingerprint(chunk_policy_fingerprint, "chunk_policy_fingerprint")
    idx = _require_strict_int(chunk_index, "chunk_index", minimum=0, maximum=MAX_CHUNK_INDEX)
    start = _require_strict_int(char_start, "char_start", minimum=0, maximum=MAX_UINT64 - 1)
    end = _require_strict_int(char_end, "char_end", minimum=1, maximum=MAX_UINT64)
    if end <= start:
        raise KnowledgeIdentityError("char_end must be strictly greater than char_start")
    text_hash = _require_fingerprint(chunk_text_sha256, "chunk_text_sha256")
    return _derive_uuid5(
        KNOWLEDGE_CHUNK_NAMESPACE,
        {
            "char_end": end,
            "char_start": start,
            "chunk_index": idx,
            "chunk_policy_fingerprint": cp_fp,
            "chunk_text_sha256": text_hash,
            "document_revision_id": doc_rev,
        },
    )


def derive_corpus_generation_id(
    tenant_id: UUID,
    eligible_document_revision_ids: Sequence[UUID],
    embedding_model_id: str,
    embedding_artifact_sha256: str,
    index_config_fingerprint: str,
    activation_epoch: int,
) -> UUID:
    """Derive UUIDv5(CORPUS_GENERATION_NAMESPACE, sha256(tenant, revisions, model, index, epoch))."""
    tid = _require_uuid(tenant_id, "tenant_id")
    revs = _require_unique_sorted_uuids(
        eligible_document_revision_ids,
        "eligible_document_revision_ids",
        max_length=MAX_ELIGIBLE_REVISIONS,
    )
    model_id = _require_identifier(embedding_model_id, "embedding_model_id")
    art_sha = _require_fingerprint(
        embedding_artifact_sha256, "embedding_artifact_sha256"
    )
    idx_fp = _require_fingerprint(index_config_fingerprint, "index_config_fingerprint")
    epoch = _require_strict_int(
        activation_epoch, "activation_epoch", minimum=1, maximum=MAX_UINT64
    )
    return _derive_uuid5(
        CORPUS_GENERATION_NAMESPACE,
        {
            "activation_epoch": epoch,
            "eligible_document_revision_ids": revs,
            "embedding_artifact_sha256": art_sha,
            "embedding_model_id": model_id,
            "index_config_fingerprint": idx_fp,
            "tenant_id": tid,
        },
    )


def compute_corpus_manifest_fingerprint(
    tenant_id: UUID,
    eligible_document_revision_ids: Sequence[UUID],
    eligible_chunk_ids: Sequence[UUID],
    embedding_model_id: str,
    embedding_artifact_sha256: str,
    index_config_fingerprint: str,
) -> str:
    """Compute canonical 64-char SHA-256 fingerprint over active corpus manifest."""
    tid = _require_uuid(tenant_id, "tenant_id")
    revs = _require_unique_sorted_uuids(
        eligible_document_revision_ids,
        "eligible_document_revision_ids",
        max_length=MAX_ELIGIBLE_REVISIONS,
    )
    chunks = _require_unique_sorted_uuids(
        eligible_chunk_ids,
        "eligible_chunk_ids",
        max_length=MAX_ELIGIBLE_CHUNKS,
    )
    model_id = _require_identifier(embedding_model_id, "embedding_model_id")
    art_sha = _require_fingerprint(
        embedding_artifact_sha256, "embedding_artifact_sha256"
    )
    idx_fp = _require_fingerprint(index_config_fingerprint, "index_config_fingerprint")
    try:
        canonical = _canonical_bytes(
            {
                "eligible_chunk_ids": chunks,
                "eligible_document_revision_ids": revs,
                "embedding_artifact_sha256": art_sha,
                "embedding_model_id": model_id,
                "index_config_fingerprint": idx_fp,
                "tenant_id": tid,
            },
            MAX_IDENTITY_PROJECTION_BYTES,
        )
        return hashlib.sha256(canonical).hexdigest()
    except Exception as exc:
        raise KnowledgeIdentityError(
            "Failed to compute corpus manifest fingerprint"
        ) from exc
