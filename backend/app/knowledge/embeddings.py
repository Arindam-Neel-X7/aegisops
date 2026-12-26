"""Pinned BGE-M3 offline embedding artifact verifier and bounded CPU adapter (Task 6.5-E1).

Implements approved Task 6.5-D1 decisions D65-02, D65-03, and D65-05 under
Task 6.5-CH1-R1 Option A execution disposition:
1. Authenticates the exact 8-file local `BAAI/bge-m3@5617a9f61b028005a4858fdac845db406aefb181`
   bundle and separately reviewed `kb65-dense-onnx-cpu/1` companion lock BEFORE
   any session construction:
   - Rejects unapproved companion locks, deferred sentinel self-approval,
     cross-deployment replays, fake all-zero digests, missing/extra files,
     `onnx/tokenizer.json` root substitution, symlinks/reparse points/hardlinks,
     external/escaping paths, Git LFS pointers, wrong sizes/SHA-256s/Git blob OIDs,
     and remote download/code flags.
   - Streams file hashing in fixed 64 KiB blocks so multi-gigabyte external data
     shards (`onnx/model.onnx_data`, 2.26 GiB) verify in constant RAM.
2. Enforces exact D65-03 execution and resource bounds:
   - `CPUExecutionProvider` only (zero CUDA/GPU/remote fallback), sequential
     deterministic mode, graph optimizations disabled, `intra_op=2`, `inter_op=1`,
     tokenizer parallelism disabled.
   - Sequential batches in canonical chunk UUID order, capped at 4 sequences and
     2,048 padded tokens per batch (right-padded with ID `1`, mask `0`, BOS `0`,
     EOS `2`), 16 MiB raw vector buffer ceiling, host RAM (`>= 6 GiB` start floor,
     `>= 1.5 GiB` remaining floor, `<= 4 GiB` worker RSS), cache drive (`>= 20 GiB`
     free), and monotonic/lease deadline (`240 s` work + `60 s` DB settlement reserve,
     `1,200 s` job cap, `15 s` per-call cap; equality expires).
3. Enforces exact D65-05 canonical float32 little-endian L2 normalization:
   - Rejects wrong dimensions (`!= 1024`), booleans, non-finite values (`NaN`/`Inf`),
     and zero vectors.
   - Ordered double-precision sum-of-squares and division -> IEEE-754 binary32
     little-endian (ties-to-even), canonicalizing `-0.0` to `+0.0`, verified
     against `verify_l2_unit_norm` (`0.0001` tolerance).
   - Separate reproducibility drift verification (`<= 0.00001` same-profile,
     `<= 0.00010` cross-qualified CPU, cosine `>= 0.99999`).
4. Explicit fail-closed outcomes on wrong dimensions, non-finite/zero vectors,
   timeouts, and partial-batch failures (discarding all prior batch outputs
   atomically with secret-free, non-echoing `EmbeddingRejectionRecord`).

Zero static imports of `onnxruntime`, `tokenizers`, `torch`, `transformers`,
`pymilvus`, HTTP/network, database, or broker libraries. Live ONNX Runtime
execution uses lazy `importlib.import_module("onnxruntime")` strictly after
artifact, companion-lock, and host resource preflight verification.
"""

from __future__ import annotations

from collections.abc import Sequence
import ctypes
from dataclasses import dataclass
from decimal import Decimal
from enum import StrEnum
import hashlib
import importlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import time
from typing import Any, Literal, Protocol
from uuid import UUID

from app.knowledge.config import (
    PINNED_BGE_M3_DIMENSION,
    PINNED_BGE_M3_MODEL_ID,
    PINNED_BGE_M3_REVISION,
    PINNED_BGE_M3_TOKENIZER_JSON_SHA256,
    KnowledgeConfigError,
    KnowledgePolicyConfig,
    compute_index_config_fingerprint,
    compute_knowledge_policy_fingerprint,
    default_knowledge_policy_config,
    validate_knowledge_policy_before_execution,
    verify_l2_unit_norm,
)
from app.knowledge.ingestion import (
    SourceToChunkProvenanceLedger,
    TokenizerPort,
    compute_vector_content_id,
)

__all__ = [
    "EMBEDDING_PROFILE_ID",
    "COMPANION_LOCK_SCHEMA_VERSION",
    "EMBEDDING_CAPTURE_SCHEMA_VERSION",
    "ALLOWED_EXECUTION_PROVIDER",
    "REQUIRED_ONNX_POOLING_RULE_ID",
    "DENIED_ONNX_TOKENIZER_RELPATH",
    "BOS_TOKEN_ID",
    "PADDING_TOKEN_ID",
    "EOS_TOKEN_ID",
    "MAX_BATCH_SEQUENCES",
    "MAX_SEQUENCE_TOKENS",
    "MAX_PADDED_TOKENS_PER_BATCH",
    "MAX_VECTOR_BUFFER_BYTES",
    "CPU_INTRA_OP_THREADS",
    "CPU_INTER_OP_THREADS",
    "LEASE_SECONDS",
    "WORK_BUDGET_SECONDS",
    "PUBLICATION_RESERVE_SECONDS",
    "JOB_ELAPSED_CAP_SECONDS",
    "MAX_CALL_SECONDS",
    "CANCELLATION_SECONDS",
    "MIN_AVAILABLE_HOST_RAM_MIB",
    "MIN_REMAINING_HOST_RAM_MIB",
    "MAX_WORKER_RSS_MIB",
    "MIN_CACHE_DRIVE_FREE_GIB",
    "MAX_TEMP_DISK_GIB",
    "L2_NORM_TOLERANCE",
    "SAME_PROFILE_MAX_ABS_DIFF",
    "CROSS_QUALIFIED_CPU_MAX_ABS_DIFF",
    "MIN_REPRODUCIBILITY_COSINE",
    "BGE_M3_REQUIRED_8_FILE_PATHS",
    "BGE_M3_PINNED_INVENTORY_SPECS",
    "EmbeddingRejectionCode",
    "EmbeddingRejectionRecord",
    "EmbeddingAdapterError",
    "ArtifactFileEntry",
    "RuntimeSessionFlags",
    "RuntimeProfileDescriptor",
    "EmbeddingCompanionLock",
    "VerifiedArtifactBundle",
    "HostResourceSnapshot",
    "HostResourceProbePort",
    "OSHostResourceProbe",
    "EmbeddingExecutionBudget",
    "OnnxGraphSignature",
    "CanonicalDenseVector",
    "VectorReproducibilityReport",
    "EmbeddedChunkVectorRecord",
    "EmbeddingBatchCapture",
    "EmbeddingRuntimePort",
    "OnnxCpuDenseEmbeddingRuntime",
    "DeterministicFixtureEmbeddingRuntime",
    "compute_git_blob_oid",
    "compute_profile_digest",
    "compute_embedding_artifact_sha256",
    "verify_local_artifact_bundle",
    "canonicalize_dense_vector_fp32",
    "compare_dense_vectors_reproducibility",
    "PinnedBgeM3EmbeddingAdapter",
]

EMBEDDING_PROFILE_ID: Literal["kb65-dense-onnx-cpu/1"] = "kb65-dense-onnx-cpu/1"
COMPANION_LOCK_SCHEMA_VERSION: Literal["phase6-kb65-embedding-companion-lock/1.0"] = (
    "phase6-kb65-embedding-companion-lock/1.0"
)
EMBEDDING_CAPTURE_SCHEMA_VERSION: Literal["phase6-kb65-embedding-capture/1.0"] = (
    "phase6-kb65-embedding-capture/1.0"
)
ALLOWED_EXECUTION_PROVIDER: Literal["CPUExecutionProvider"] = "CPUExecutionProvider"
REQUIRED_ONNX_POOLING_RULE_ID: Literal["FIRST_TOKEN_CLS_DENSE_L2_FP32_LE/1"] = (
    "FIRST_TOKEN_CLS_DENSE_L2_FP32_LE/1"
)
DENIED_ONNX_TOKENIZER_RELPATH: Literal["onnx/tokenizer.json"] = "onnx/tokenizer.json"

BOS_TOKEN_ID: int = 0
PADDING_TOKEN_ID: int = 1
EOS_TOKEN_ID: int = 2

MAX_BATCH_SEQUENCES: int = 4
MAX_SEQUENCE_TOKENS: int = 512
MAX_PADDED_TOKENS_PER_BATCH: int = 2_048
MAX_VECTOR_BUFFER_BYTES: int = 16 * 1024 * 1024
CPU_INTRA_OP_THREADS: int = 2
CPU_INTER_OP_THREADS: int = 1
LEASE_SECONDS: int = 300
WORK_BUDGET_SECONDS: int = 240
PUBLICATION_RESERVE_SECONDS: int = 60
JOB_ELAPSED_CAP_SECONDS: int = 1_200
MAX_CALL_SECONDS: int = 15
CANCELLATION_SECONDS: int = 5
MIN_AVAILABLE_HOST_RAM_MIB: int = 6_144
MIN_REMAINING_HOST_RAM_MIB: int = 1_536
MAX_WORKER_RSS_MIB: int = 4_096
MIN_CACHE_DRIVE_FREE_GIB: int = 20
MAX_TEMP_DISK_GIB: int = 12

L2_NORM_TOLERANCE: Decimal = Decimal("0.0001")
SAME_PROFILE_MAX_ABS_DIFF: Decimal = Decimal("0.00001")
CROSS_QUALIFIED_CPU_MAX_ABS_DIFF: Decimal = Decimal("0.00010")
MIN_REPRODUCIBILITY_COSINE: Decimal = Decimal("0.99999")

_SHA256_HEX_RE: re.Pattern[str] = re.compile(r"^[0-9a-f]{64}$")
_GIT_OID_RE: re.Pattern[str] = re.compile(r"^[0-9a-f]{40}$")
_SAFE_ARTIFACT_REL_RE: re.Pattern[str] = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]*(?:/[A-Za-z0-9][A-Za-z0-9._-]*){0,3}$"
)
_LFS_POINTER_PREFIX: bytes = b"version https://git-lfs.github.com/spec/v1"
_HASH_BLOCK_BYTES: int = 65_536
_NEGATIVE_ZERO_F32_BYTES: bytes = b"\x00\x00\x00\x80"
_POSITIVE_ZERO_F32_BYTES: bytes = b"\x00\x00\x00\x00"

# Exact pinned 8-file inventory from approved Task 6.5-D1 (01_profile_and_artifact_decisions.json)
BGE_M3_PINNED_INVENTORY_SPECS: tuple[dict[str, Any], ...] = (
    {
        "path": "config.json",
        "size": 687,
        "git_blob_oid": "e6eda1c72da8f9dc30fdd9b69c73d35af3b7a7ad",
        "lfs_sha256": None,
    },
    {
        "path": "onnx/Constant_7_attr__value",
        "size": 65552,
        "git_blob_oid": "3cdc05e5f550d8bd136f28efcea0ad5e6b4169c8",
        "lfs_sha256": None,
    },
    {
        "path": "onnx/config.json",
        "size": 698,
        "git_blob_oid": "aadef53b97586be7cafa2c06837a0bd53f1f1ded",
        "lfs_sha256": None,
    },
    {
        "path": "onnx/model.onnx",
        "size": 724923,
        "git_blob_oid": "8e9ce19bdaa98360f1c9c87124833df0418feeeb",
        "lfs_sha256": "f84251230831afb359ab26d9fd37d5936d4d9bb5d1d5410e66442f630f24435b",
    },
    {
        "path": "onnx/model.onnx_data",
        "size": 2266820608,
        "git_blob_oid": "cd06d39e2ebd4c7bfa2a48f610c918712dc1243d",
        "lfs_sha256": "1eebfb28493f67bba03ce0ef64bfdc7fc5a3bd9d7493f818bb1d78cd798416b4",
    },
    {
        "path": "special_tokens_map.json",
        "size": 964,
        "git_blob_oid": "b1879d702821e753ffe4245048eee415d54a9385",
        "lfs_sha256": None,
    },
    {
        "path": "tokenizer.json",
        "size": 17098108,
        "git_blob_oid": "c8fd8778874b9aa8bdafaa3bbd760f236d237dd6",
        "lfs_sha256": PINNED_BGE_M3_TOKENIZER_JSON_SHA256,
    },
    {
        "path": "tokenizer_config.json",
        "size": 444,
        "git_blob_oid": "dc69ac559dcba2694012009aaa108c614541789a",
        "lfs_sha256": None,
    },
)
BGE_M3_REQUIRED_8_FILE_PATHS: tuple[str, ...] = tuple(
    spec["path"] for spec in BGE_M3_PINNED_INVENTORY_SPECS
)


class EmbeddingRejectionCode(StrEnum):
    """Closed deterministic failure outcomes for Task 6.5-E1 embedding qualification."""

    COMPANION_LOCK_INVALID = "COMPANION_LOCK_INVALID"
    ARTIFACT_DIGEST_MISMATCH = "ARTIFACT_DIGEST_MISMATCH"
    ARTIFACT_BUNDLE_INVALID = "ARTIFACT_BUNDLE_INVALID"
    ROOT_TOKENIZER_SUBSTITUTION_FORBIDDEN = "ROOT_TOKENIZER_SUBSTITUTION_FORBIDDEN"
    SYMLINK_OR_PATH_ESCAPE_FORBIDDEN = "SYMLINK_OR_PATH_ESCAPE_FORBIDDEN"
    REMOTE_ACCESS_FORBIDDEN = "REMOTE_ACCESS_FORBIDDEN"
    UNAPPROVED_EXECUTION_PROVIDER = "UNAPPROVED_EXECUTION_PROVIDER"
    GRAPH_IO_MISMATCH = "GRAPH_IO_MISMATCH"
    VECTOR_DIMENSION_MISMATCH = "VECTOR_DIMENSION_MISMATCH"
    VECTOR_NONFINITE_OR_ZERO = "VECTOR_NONFINITE_OR_ZERO"
    VECTOR_NORM_OUT_OF_TOLERANCE = "VECTOR_NORM_OUT_OF_TOLERANCE"
    REPRODUCIBILITY_DRIFT_EXCEEDED = "REPRODUCIBILITY_DRIFT_EXCEEDED"
    BATCH_BUDGET_EXCEEDED = "BATCH_BUDGET_EXCEEDED"
    VECTOR_BUFFER_LIMIT_EXCEEDED = "VECTOR_BUFFER_LIMIT_EXCEEDED"
    HOST_RESOURCE_LIMIT_EXCEEDED = "HOST_RESOURCE_LIMIT_EXCEEDED"
    DEADLINE_OR_LEASE_EXPIRED = "DEADLINE_OR_LEASE_EXPIRED"
    CALL_TIMEOUT_EXCEEDED = "CALL_TIMEOUT_EXCEEDED"
    PARTIAL_BATCH_FAILURE = "PARTIAL_BATCH_FAILURE"
    RUNTIME_DEPENDENCY_DEFERRED = "RUNTIME_DEPENDENCY_DEFERRED"
    TENANT_OR_CHUNK_MISMATCH = "TENANT_OR_CHUNK_MISMATCH"


@dataclass(frozen=True, slots=True)
class EmbeddingRejectionRecord:
    """Secret-free, non-echoing diagnostic record for any embedding failure."""

    rejection_code: EmbeddingRejectionCode
    detail_code: str
    batch_index: int | None = None
    chunk_id: str | None = None
    raw_text_echoed: Literal[False] = False


class EmbeddingAdapterError(ValueError):
    """Fail-closed exception carrying a structured non-echoing EmbeddingRejectionRecord."""

    def __init__(self, record: EmbeddingRejectionRecord) -> None:
        self.record = record
        super().__init__(
            f"Embedding rejected [{record.rejection_code.value}] "
            f"(detail={record.detail_code}, batch_index={record.batch_index}, "
            f"chunk_id={record.chunk_id})"
        )


def _reject(
    code: EmbeddingRejectionCode,
    detail: str,
    *,
    batch_index: int | None = None,
    chunk_id: str | None = None,
) -> EmbeddingAdapterError:
    return EmbeddingAdapterError(
        EmbeddingRejectionRecord(
            rejection_code=code,
            detail_code=detail,
            batch_index=batch_index,
            chunk_id=chunk_id,
        )
    )


def _codec_k_bytes(obj: Any) -> bytes:
    return json.dumps(
        obj,
        sort_keys=True,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
    ).encode("utf-8")


def _kb65_hash(tag: str, body: Any) -> str:
    return hashlib.sha256(_codec_k_bytes([f"kb65/1/{tag}", body])).hexdigest()


def _require_nonzero_sha256(
    value: Any,
    detail: str,
    *,
    code: EmbeddingRejectionCode = EmbeddingRejectionCode.COMPANION_LOCK_INVALID,
) -> str:
    if (
        type(value) is not str  # noqa: E721
        or _SHA256_HEX_RE.fullmatch(value) is None
        or value == "0" * 64
    ):
        raise _reject(code, detail)
    return value


def _require_git_oid(value: Any, detail: str) -> str:
    if type(value) is not str or _GIT_OID_RE.fullmatch(value) is None:  # noqa: E721
        raise _reject(EmbeddingRejectionCode.ARTIFACT_BUNDLE_INVALID, detail)
    return value


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_finite_number(value: Any) -> bool:
    return (
        not isinstance(value, bool)
        and isinstance(value, (int, float))
        and math.isfinite(float(value))
    )


def _require_nonempty_str(
    value: Any,
    detail: str,
    *,
    code: EmbeddingRejectionCode = EmbeddingRejectionCode.COMPANION_LOCK_INVALID,
) -> str:
    if type(value) is not str or not value.strip():  # noqa: E721
        raise _reject(code, detail)
    return value


# ============================================================================
# COMPANION LOCK, 8-FILE LOCAL ARTIFACT BUNDLE & DIGESTS (D65-02)
# ============================================================================


@dataclass(frozen=True, slots=True)
class ArtifactFileEntry:
    """Single pinned file entry inside the 8-file offline BGE-M3 ONNX bundle."""

    relative_path: str
    size: int
    sha256: str
    git_blob_oid: str
    is_lfs: bool


@dataclass(frozen=True, slots=True)
class RuntimeSessionFlags:
    """Deterministic CPUExecutionProvider session configuration per D65-02/D65-03."""

    sequential_execution: Literal[True] = True
    deterministic_compute: Literal[True] = True
    graph_optimization_disabled: Literal[True] = True
    intra_op_num_threads: Literal[2] = 2
    inter_op_num_threads: Literal[1] = 1
    tokenizer_parallelism: Literal[False] = False
    allow_custom_ops: Literal[False] = False
    trust_remote_code: Literal[False] = False
    offline_only: Literal[True] = True


@dataclass(frozen=True, slots=True)
class RuntimeProfileDescriptor:
    """Deterministic profile inputs bound into `kb65/1/runtime` profile digest."""

    profile_id: str
    python_abi: str
    os_arch: str
    cpu_feature_profile: str
    wheel_triples: tuple[tuple[str, str, str], ...]
    ort_version: str
    execution_provider: str
    session_flags: RuntimeSessionFlags
    tokenizers_version: str
    tokenizer_sha256: str
    graph_io_signature_digest: str
    pooling_rule_id: str
    numeric_rules_digest: str
    knowledge_policy_fingerprint: str
    index_config_fingerprint: str


@dataclass(frozen=True, slots=True)
class EmbeddingCompanionLock:
    """Separately reviewed companion lock authorizing offline `kb65-dense-onnx-cpu/1` load."""

    schema_version: str
    profile_id: str
    repo_id: str
    revision: str
    deployment_id: UUID
    knowledge_policy_fingerprint: str
    index_config_fingerprint: str
    decision_sha256: str
    authorization_receipt_sha256: str
    approved_for_load: bool
    entries: tuple[ArtifactFileEntry, ...]
    profile_descriptor: RuntimeProfileDescriptor
    expected_profile_digest: str
    expected_embedding_artifact_sha256: str
    remote_code_enabled: bool = False
    remote_hub_fallback_enabled: bool = False


@dataclass(frozen=True, slots=True)
class VerifiedArtifactBundle:
    """Cryptographically verified 8-file offline bundle ready for CPU runtime construction."""

    bundle_root: Path
    repo_id: str
    revision: str
    profile_id: str
    deployment_id: UUID
    profile_digest: str
    embedding_artifact_sha256: str
    tokenizer_json_path: Path
    onnx_model_path: Path
    verified_entries: tuple[ArtifactFileEntry, ...]
    is_live_pinned_8file_inventory: bool


def compute_git_blob_oid(path: Path) -> str:
    """Stream-compute Git SHA-1 blob OID `sha1('blob <size>\\0' + content)` in 64 KiB blocks."""
    size = path.stat().st_size
    h = hashlib.sha1()  # noqa: S324 — required by Git blob object specification
    h.update(f"blob {size}\0".encode("ascii"))
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(_HASH_BLOCK_BYTES)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _stream_verified_local_file(
    path: Path,
    *,
    lstat_res: os.stat_result,
    compute_git_oid: bool,
) -> tuple[int, str, bytes, str | None]:
    """Single-handle verified streaming hash with fstat identity check (eliminates double-open TOCTOU)."""
    open_flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), open_flags)
    except OSError as exc:
        raise _reject(
            EmbeddingRejectionCode.ARTIFACT_BUNDLE_INVALID,
            "ARTIFACT_FILE_OPEN_FAILED",
        ) from exc

    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise _reject(
                EmbeddingRejectionCode.ARTIFACT_BUNDLE_INVALID,
                "ARTIFACT_FILE_NOT_REGULAR",
            )
        if fst.st_nlink != 1:
            raise _reject(
                EmbeddingRejectionCode.SYMLINK_OR_PATH_ESCAPE_FORBIDDEN,
                "ARTIFACT_HARDLINK_FORBIDDEN",
            )
        if (fst.st_dev, fst.st_ino) != (lstat_res.st_dev, lstat_res.st_ino):
            raise _reject(
                EmbeddingRejectionCode.SYMLINK_OR_PATH_ESCAPE_FORBIDDEN,
                "ARTIFACT_HANDLE_IDENTITY_CHANGED",
            )
        sha_h = hashlib.sha256()
        oid_h = hashlib.sha1() if compute_git_oid else None  # noqa: S324
        if oid_h is not None:
            oid_h.update(f"blob {fst.st_size}\0".encode("ascii"))
        total = 0
        head = b""
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            while True:
                block = fh.read(_HASH_BLOCK_BYTES)
                if not block:
                    break
                if not head:
                    head = block[:64]
                total += len(block)
                sha_h.update(block)
                if oid_h is not None:
                    oid_h.update(block)
            eof_st = os.fstat(fh.fileno())
            if eof_st.st_size != total or total != fst.st_size:
                raise _reject(
                    EmbeddingRejectionCode.ARTIFACT_DIGEST_MISMATCH,
                    "ARTIFACT_FILE_MODIFIED_DURING_READ",
                )
        return (
            total,
            sha_h.hexdigest(),
            head,
            (oid_h.hexdigest() if oid_h is not None else None),
        )
    finally:
        if fd >= 0:
            os.close(fd)


def _is_win_reparse_point(path: Path) -> bool:
    if os.name != "nt":
        return False
    kernel32 = getattr(ctypes, "WinDLL", None)
    if kernel32 is None:
        return False
    attrs = int(kernel32("kernel32", use_last_error=True).GetFileAttributesW(str(path)))
    if attrs == 0xFFFFFFFF:
        return False
    return bool(attrs & 0x00000400)


def _check_safe_local_node(path: Path, *, expect_dir: bool) -> os.stat_result:
    try:
        lst = os.lstat(path)
    except OSError as exc:
        raise _reject(
            EmbeddingRejectionCode.ARTIFACT_BUNDLE_INVALID,
            "ARTIFACT_PATH_MISSING_OR_UNREADABLE",
        ) from exc
    if stat.S_ISLNK(lst.st_mode) or _is_win_reparse_point(path):
        raise _reject(
            EmbeddingRejectionCode.SYMLINK_OR_PATH_ESCAPE_FORBIDDEN,
            "ARTIFACT_SYMLINK_OR_REPARSE_FORBIDDEN",
        )
    if expect_dir:
        if not stat.S_ISDIR(lst.st_mode):
            raise _reject(
                EmbeddingRejectionCode.ARTIFACT_BUNDLE_INVALID,
                "ARTIFACT_ROOT_NOT_DIRECTORY",
            )
    else:
        if not stat.S_ISREG(lst.st_mode):
            raise _reject(
                EmbeddingRejectionCode.ARTIFACT_BUNDLE_INVALID,
                "ARTIFACT_FILE_NOT_REGULAR",
            )
        if lst.st_nlink != 1:
            raise _reject(
                EmbeddingRejectionCode.SYMLINK_OR_PATH_ESCAPE_FORBIDDEN,
                "ARTIFACT_HARDLINK_FORBIDDEN",
            )
    return lst


def compute_profile_digest(desc: RuntimeProfileDescriptor) -> str:
    """Compute canonical `kb65/1/runtime` profile digest per D65-02."""
    if not isinstance(desc, RuntimeProfileDescriptor):
        raise _reject(
            EmbeddingRejectionCode.COMPANION_LOCK_INVALID,
            "INVALID_RUNTIME_PROFILE_DESCRIPTOR",
        )
    if desc.profile_id != EMBEDDING_PROFILE_ID:
        raise _reject(
            EmbeddingRejectionCode.COMPANION_LOCK_INVALID,
            "UNSUPPORTED_EMBEDDING_PROFILE_ID",
        )
    if desc.execution_provider != ALLOWED_EXECUTION_PROVIDER:
        raise _reject(
            EmbeddingRejectionCode.UNAPPROVED_EXECUTION_PROVIDER,
            "ONLY_CPU_EXECUTION_PROVIDER_ALLOWED",
        )
    flags = desc.session_flags
    if not isinstance(flags, RuntimeSessionFlags):
        raise _reject(
            EmbeddingRejectionCode.COMPANION_LOCK_INVALID,
            "INVALID_SESSION_FLAGS",
        )
    if (
        flags.sequential_execution is not True
        or flags.deterministic_compute is not True
        or flags.graph_optimization_disabled is not True
        or not _is_strict_int(flags.intra_op_num_threads)
        or flags.intra_op_num_threads != CPU_INTRA_OP_THREADS
        or not _is_strict_int(flags.inter_op_num_threads)
        or flags.inter_op_num_threads != CPU_INTER_OP_THREADS
        or flags.tokenizer_parallelism is not False
        or flags.allow_custom_ops is not False
        or flags.trust_remote_code is not False
        or flags.offline_only is not True
    ):
        raise _reject(
            EmbeddingRejectionCode.COMPANION_LOCK_INVALID,
            "NON_DETERMINISTIC_OR_UNSAFE_SESSION_FLAGS",
        )
    _require_nonempty_str(desc.python_abi, "EMPTY_OR_INVALID_PYTHON_ABI")
    _require_nonempty_str(desc.os_arch, "EMPTY_OR_INVALID_OS_ARCH")
    _require_nonempty_str(
        desc.cpu_feature_profile, "EMPTY_OR_INVALID_CPU_FEATURE_PROFILE"
    )
    _require_nonempty_str(desc.ort_version, "EMPTY_OR_INVALID_ORT_VERSION")
    _require_nonempty_str(
        desc.tokenizers_version, "EMPTY_OR_INVALID_TOKENIZERS_VERSION"
    )
    if desc.pooling_rule_id != REQUIRED_ONNX_POOLING_RULE_ID:
        raise _reject(
            EmbeddingRejectionCode.GRAPH_IO_MISMATCH,
            "UNAPPROVED_POOLING_RULE_ID",
        )
    _require_nonzero_sha256(desc.tokenizer_sha256, "INVALID_PROFILE_TOKENIZER_SHA256")
    _require_nonzero_sha256(
        desc.graph_io_signature_digest, "INVALID_GRAPH_IO_SIGNATURE_DIGEST"
    )
    _require_nonzero_sha256(desc.numeric_rules_digest, "INVALID_NUMERIC_RULES_DIGEST")
    _require_nonzero_sha256(
        desc.knowledge_policy_fingerprint, "INVALID_KNOWLEDGE_POLICY_FINGERPRINT"
    )
    _require_nonzero_sha256(
        desc.index_config_fingerprint, "INVALID_INDEX_CONFIG_FINGERPRINT"
    )

    if not desc.wheel_triples:
        raise _reject(
            EmbeddingRejectionCode.COMPANION_LOCK_INVALID,
            "EMPTY_WHEEL_TRIPLES",
        )
    sorted_wheels: list[list[str]] = []
    for triple in sorted(desc.wheel_triples):
        if len(triple) != 3 or not all(isinstance(x, str) and x for x in triple):
            raise _reject(
                EmbeddingRejectionCode.COMPANION_LOCK_INVALID,
                "MALFORMED_WHEEL_TRIPLE",
            )
        _require_nonzero_sha256(triple[2], "INVALID_WHEEL_SHA256")
        sorted_wheels.append([triple[0], triple[1], triple[2]])

    flags_payload = {
        "allow_custom_ops": flags.allow_custom_ops,
        "deterministic_compute": flags.deterministic_compute,
        "graph_optimization_disabled": flags.graph_optimization_disabled,
        "inter_op_num_threads": flags.inter_op_num_threads,
        "intra_op_num_threads": flags.intra_op_num_threads,
        "offline_only": flags.offline_only,
        "sequential_execution": flags.sequential_execution,
        "tokenizer_parallelism": flags.tokenizer_parallelism,
        "trust_remote_code": flags.trust_remote_code,
    }
    return _kb65_hash(
        "runtime",
        [
            desc.profile_id,
            desc.python_abi,
            desc.os_arch,
            desc.cpu_feature_profile,
            sorted_wheels,
            desc.ort_version,
            desc.execution_provider,
            flags_payload,
            desc.tokenizers_version,
            desc.tokenizer_sha256,
            desc.graph_io_signature_digest,
            desc.pooling_rule_id,
            desc.numeric_rules_digest,
            desc.knowledge_policy_fingerprint,
            desc.index_config_fingerprint,
        ],
    )


def compute_embedding_artifact_sha256(
    *,
    repo_id: str,
    revision: str,
    entries: Sequence[ArtifactFileEntry],
    profile_digest: str,
) -> str:
    """Compute canonical `kb65/1/artifact` digest per D65-02."""
    if repo_id != PINNED_BGE_M3_MODEL_ID or revision != PINNED_BGE_M3_REVISION:
        raise _reject(
            EmbeddingRejectionCode.ARTIFACT_BUNDLE_INVALID,
            "UNAPPROVED_MODEL_REPO_OR_REVISION",
        )
    _require_nonzero_sha256(profile_digest, "INVALID_PROFILE_DIGEST")
    if any(e.relative_path == DENIED_ONNX_TOKENIZER_RELPATH for e in entries):
        raise _reject(
            EmbeddingRejectionCode.ROOT_TOKENIZER_SUBSTITUTION_FORBIDDEN,
            "ONNX_SIBLING_TOKENIZER_IN_LOCK_FORBIDDEN",
        )
    if len(entries) != 8:
        raise _reject(
            EmbeddingRejectionCode.ARTIFACT_BUNDLE_INVALID,
            "ARTIFACT_BUNDLE_MUST_CONTAIN_EXACTLY_8_ENTRIES",
        )
    ordered = sorted(entries, key=lambda e: e.relative_path)
    seen_paths = [e.relative_path for e in ordered]
    if tuple(seen_paths) != BGE_M3_REQUIRED_8_FILE_PATHS:
        raise _reject(
            EmbeddingRejectionCode.ARTIFACT_BUNDLE_INVALID,
            "ARTIFACT_ENTRY_PATH_SET_MISMATCH",
        )
    rows: list[list[Any]] = []
    for e in ordered:
        if not _is_strict_int(e.size) or e.size <= 0:
            raise _reject(
                EmbeddingRejectionCode.ARTIFACT_BUNDLE_INVALID,
                "INVALID_ARTIFACT_FILE_SIZE",
            )
        _require_nonzero_sha256(
            e.sha256,
            "INVALID_ARTIFACT_FILE_SHA256",
            code=EmbeddingRejectionCode.ARTIFACT_DIGEST_MISMATCH,
        )
        rows.append([e.relative_path, e.size, e.sha256])
    return _kb65_hash("artifact", [repo_id, revision, rows, profile_digest])


def verify_local_artifact_bundle(
    bundle_root: Path,
    companion_lock: EmbeddingCompanionLock,
    *,
    expected_deployment_id: UUID,
    policy: KnowledgePolicyConfig | None = None,
    enforce_live_pinned_sizes_and_oids: bool = True,
) -> VerifiedArtifactBundle:
    """Fail-closed authentication of the 8-file local BGE-M3 bundle & companion lock before load.

    Checks:
    - Companion lock explicitly approved (`approved_for_load=True`), zero remote flags,
      deployment ID bound, knowledge/index policy pins match shipped policy, non-zero
      decision/authorization digests.
    - Root directory and every intermediate directory / file are local non-reparse,
      non-symlink, single-link regular nodes inside `bundle_root`.
    - `onnx/tokenizer.json` strictly denied (`ROOT_TOKENIZER_SUBSTITUTION_FORBIDDEN`).
    - Exact 8-file closure (no missing files, no unexpected extra files, no Git LFS pointers).
    - Exact byte size, streaming SHA-256, Git blob OID (for non-LFS files), `profile_digest`,
      and `embedding_artifact_sha256`.
    """
    cfg = (
        default_knowledge_policy_config()
        if policy is None
        else validate_knowledge_policy_before_execution(policy)
    )
    kp_fp = compute_knowledge_policy_fingerprint(cfg)
    idx_fp = compute_index_config_fingerprint(cfg)

    if not isinstance(companion_lock, EmbeddingCompanionLock):
        raise _reject(
            EmbeddingRejectionCode.COMPANION_LOCK_INVALID,
            "INVALID_COMPANION_LOCK_OBJECT",
        )
    if companion_lock.remote_code_enabled or companion_lock.remote_hub_fallback_enabled:
        raise _reject(
            EmbeddingRejectionCode.REMOTE_ACCESS_FORBIDDEN,
            "REMOTE_CODE_OR_HUB_FALLBACK_FORBIDDEN",
        )
    if companion_lock.schema_version != COMPANION_LOCK_SCHEMA_VERSION:
        raise _reject(
            EmbeddingRejectionCode.COMPANION_LOCK_INVALID,
            "COMPANION_LOCK_SCHEMA_VERSION_MISMATCH",
        )
    if companion_lock.profile_id != EMBEDDING_PROFILE_ID:
        raise _reject(
            EmbeddingRejectionCode.COMPANION_LOCK_INVALID,
            "COMPANION_LOCK_PROFILE_MISMATCH",
        )
    if not companion_lock.approved_for_load:
        raise _reject(
            EmbeddingRejectionCode.COMPANION_LOCK_INVALID,
            "COMPANION_LOCK_NOT_APPROVED_FOR_LOAD",
        )
    if (
        type(expected_deployment_id) is not UUID  # noqa: E721
        or companion_lock.deployment_id != expected_deployment_id
    ):
        raise _reject(
            EmbeddingRejectionCode.COMPANION_LOCK_INVALID,
            "COMPANION_LOCK_DEPLOYMENT_MISMATCH",
        )
    if (
        companion_lock.knowledge_policy_fingerprint != kp_fp
        or companion_lock.index_config_fingerprint != idx_fp
        or companion_lock.profile_descriptor.knowledge_policy_fingerprint != kp_fp
        or companion_lock.profile_descriptor.index_config_fingerprint != idx_fp
    ):
        raise _reject(
            EmbeddingRejectionCode.COMPANION_LOCK_INVALID,
            "COMPANION_LOCK_POLICY_FINGERPRINT_MISMATCH",
        )
    _require_nonzero_sha256(companion_lock.decision_sha256, "INVALID_DECISION_SHA256")
    _require_nonzero_sha256(
        companion_lock.authorization_receipt_sha256,
        "INVALID_AUTHORIZATION_RECEIPT_SHA256",
    )

    profile_digest = compute_profile_digest(companion_lock.profile_descriptor)
    if profile_digest != companion_lock.expected_profile_digest:
        raise _reject(
            EmbeddingRejectionCode.ARTIFACT_DIGEST_MISMATCH,
            "PROFILE_DIGEST_MISMATCH",
        )

    expected_art_sha = compute_embedding_artifact_sha256(
        repo_id=companion_lock.repo_id,
        revision=companion_lock.revision,
        entries=companion_lock.entries,
        profile_digest=profile_digest,
    )
    if expected_art_sha != companion_lock.expected_embedding_artifact_sha256:
        raise _reject(
            EmbeddingRejectionCode.ARTIFACT_DIGEST_MISMATCH,
            "EMBEDDING_ARTIFACT_SHA256_MISMATCH",
        )

    if not isinstance(bundle_root, Path):
        raise _reject(
            EmbeddingRejectionCode.ARTIFACT_BUNDLE_INVALID,
            "BUNDLE_ROOT_PATH_REQUIRED",
        )
    _check_safe_local_node(bundle_root, expect_dir=True)
    resolved_root = bundle_root.resolve(strict=True)

    # Walk directory strictly without following symlinks to detect denied/extra files
    discovered_files: set[str] = set()
    onnx_dir = bundle_root / "onnx"
    for root_str, dirnames, filenames in os.walk(bundle_root, followlinks=False):
        cur_root = Path(root_str)
        if cur_root != bundle_root:
            _check_safe_local_node(cur_root, expect_dir=True)
        for dname in dirnames:
            sub_dir = cur_root / dname
            _check_safe_local_node(sub_dir, expect_dir=True)
            rel_d = sub_dir.relative_to(bundle_root).as_posix()
            if rel_d != "onnx":
                raise _reject(
                    EmbeddingRejectionCode.ARTIFACT_BUNDLE_INVALID,
                    "UNEXPECTED_SUBDIRECTORY_IN_BUNDLE",
                )
        for fname in filenames:
            fpath = cur_root / fname
            rel = fpath.relative_to(bundle_root).as_posix()
            if rel == DENIED_ONNX_TOKENIZER_RELPATH:
                raise _reject(
                    EmbeddingRejectionCode.ROOT_TOKENIZER_SUBSTITUTION_FORBIDDEN,
                    "ONNX_SIBLING_TOKENIZER_PRESENT_FORBIDDEN",
                )
            discovered_files.add(rel)

    if not onnx_dir.exists():
        raise _reject(
            EmbeddingRejectionCode.ARTIFACT_BUNDLE_INVALID,
            "MISSING_ONNX_SUBDIRECTORY",
        )

    expected_path_set = set(BGE_M3_REQUIRED_8_FILE_PATHS)
    if discovered_files != expected_path_set:
        missing = sorted(expected_path_set - discovered_files)
        extra = sorted(discovered_files - expected_path_set)
        detail = (
            f"MISSING_FILES_{len(missing)}"
            if missing
            else f"UNEXPECTED_EXTRA_FILES_{len(extra)}"
        )
        raise _reject(EmbeddingRejectionCode.ARTIFACT_BUNDLE_INVALID, detail)

    pinned_by_path = {s["path"]: s for s in BGE_M3_PINNED_INVENTORY_SPECS}
    ordered_entries = tuple(
        sorted(companion_lock.entries, key=lambda e: e.relative_path)
    )
    verified: list[ArtifactFileEntry] = []

    for entry in ordered_entries:
        if _SAFE_ARTIFACT_REL_RE.fullmatch(entry.relative_path) is None:
            raise _reject(
                EmbeddingRejectionCode.SYMLINK_OR_PATH_ESCAPE_FORBIDDEN,
                "UNSAFE_ARTIFACT_RELATIVE_PATH",
            )
        _require_git_oid(entry.git_blob_oid, "INVALID_GIT_BLOB_OID")
        fpath = bundle_root / entry.relative_path
        lst = _check_safe_local_node(fpath, expect_dir=False)
        resolved_f = fpath.resolve(strict=True)
        if not resolved_f.is_relative_to(resolved_root):
            raise _reject(
                EmbeddingRejectionCode.SYMLINK_OR_PATH_ESCAPE_FORBIDDEN,
                "ARTIFACT_FILE_ESCAPED_BUNDLE_ROOT",
            )

        actual_size, actual_sha, head_bytes, actual_oid = _stream_verified_local_file(
            fpath,
            lstat_res=lst,
            compute_git_oid=not entry.is_lfs,
        )
        if head_bytes.startswith(_LFS_POINTER_PREFIX):
            raise _reject(
                EmbeddingRejectionCode.ARTIFACT_BUNDLE_INVALID,
                "UNRESOLVED_GIT_LFS_POINTER_FORBIDDEN",
            )
        if actual_size != entry.size:
            raise _reject(
                EmbeddingRejectionCode.ARTIFACT_DIGEST_MISMATCH,
                "ARTIFACT_FILE_SIZE_MISMATCH",
            )
        if actual_sha != entry.sha256:
            raise _reject(
                EmbeddingRejectionCode.ARTIFACT_DIGEST_MISMATCH,
                "ARTIFACT_FILE_SHA256_MISMATCH",
            )

        if not entry.is_lfs and actual_oid != entry.git_blob_oid:
            raise _reject(
                EmbeddingRejectionCode.ARTIFACT_DIGEST_MISMATCH,
                "ARTIFACT_GIT_BLOB_OID_MISMATCH",
            )

        if enforce_live_pinned_sizes_and_oids:
            pin = pinned_by_path[entry.relative_path]
            expected_is_lfs = pin["lfs_sha256"] is not None
            if entry.is_lfs is not expected_is_lfs:
                raise _reject(
                    EmbeddingRejectionCode.ARTIFACT_BUNDLE_INVALID,
                    "PINNED_INVENTORY_LFS_FLAG_MISMATCH",
                )
            if actual_size != pin["size"] or entry.git_blob_oid != pin["git_blob_oid"]:
                raise _reject(
                    EmbeddingRejectionCode.ARTIFACT_DIGEST_MISMATCH,
                    "PINNED_INVENTORY_SIZE_OR_OID_MISMATCH",
                )
            if pin["lfs_sha256"] is not None and actual_sha != pin["lfs_sha256"]:
                raise _reject(
                    EmbeddingRejectionCode.ARTIFACT_DIGEST_MISMATCH,
                    "PINNED_LFS_SHA256_MISMATCH",
                )

        if entry.relative_path == "tokenizer.json":
            if actual_sha != companion_lock.profile_descriptor.tokenizer_sha256:
                raise _reject(
                    EmbeddingRejectionCode.ROOT_TOKENIZER_SUBSTITUTION_FORBIDDEN,
                    "ROOT_TOKENIZER_SHA256_MISMATCH",
                )
            if (
                enforce_live_pinned_sizes_and_oids
                and actual_sha != PINNED_BGE_M3_TOKENIZER_JSON_SHA256
            ):
                raise _reject(
                    EmbeddingRejectionCode.ROOT_TOKENIZER_SUBSTITUTION_FORBIDDEN,
                    "ROOT_TOKENIZER_NOT_PINNED_BGE_M3",
                )

        verified.append(entry)

    return VerifiedArtifactBundle(
        bundle_root=resolved_root,
        repo_id=companion_lock.repo_id,
        revision=companion_lock.revision,
        profile_id=companion_lock.profile_id,
        deployment_id=companion_lock.deployment_id,
        profile_digest=profile_digest,
        embedding_artifact_sha256=expected_art_sha,
        tokenizer_json_path=resolved_root / "tokenizer.json",
        onnx_model_path=resolved_root / "onnx" / "model.onnx",
        verified_entries=tuple(verified),
        is_live_pinned_8file_inventory=enforce_live_pinned_sizes_and_oids,
    )


# ============================================================================
# CANONICAL FLOAT32 L2 NORMALIZATION & REPRODUCIBILITY CHECKS (D65-05)
# ============================================================================


@dataclass(frozen=True, slots=True)
class CanonicalDenseVector:
    """L2-normalized canonical IEEE-754 float32 little-endian 1024-d dense vector."""

    values: tuple[float, ...]
    fp32_le_bytes: bytes
    vector_sha256: str
    l2_norm: float
    dimension: int


@dataclass(frozen=True, slots=True)
class VectorReproducibilityReport:
    """Comparison metrics between two dense vectors under D65-05 tolerances."""

    mode: Literal["same_profile", "cross_qualified_cpu"]
    max_abs_diff: float
    cosine_similarity: float
    max_abs_threshold: Decimal
    min_cosine_threshold: Decimal
    passed: bool


def canonicalize_dense_vector_fp32(
    raw_vector: Sequence[float],
    *,
    policy: KnowledgePolicyConfig | None = None,
    batch_index: int | None = None,
    chunk_id: str | None = None,
) -> CanonicalDenseVector:
    """Normalize a raw dense vector via double-precision L2 -> canonical float32 LE (`-0.0 -> +0.0`)."""
    cfg = (
        default_knowledge_policy_config()
        if policy is None
        else validate_knowledge_policy_before_execution(policy)
    )
    dim = cfg.embedding.dimension
    if isinstance(raw_vector, (str, bytes)) or not isinstance(raw_vector, Sequence):
        raise _reject(
            EmbeddingRejectionCode.VECTOR_DIMENSION_MISMATCH,
            "VECTOR_NOT_NUMERIC_SEQUENCE",
            batch_index=batch_index,
            chunk_id=chunk_id,
        )
    if len(raw_vector) != dim:
        raise _reject(
            EmbeddingRejectionCode.VECTOR_DIMENSION_MISMATCH,
            f"EXPECTED_DIM_{dim}_GOT_{len(raw_vector)}",
            batch_index=batch_index,
            chunk_id=chunk_id,
        )

    doubles: list[float] = []
    sq_sum = 0.0
    for val in raw_vector:
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            raise _reject(
                EmbeddingRejectionCode.VECTOR_NONFINITE_OR_ZERO,
                "NON_NUMERIC_OR_BOOL_VECTOR_ELEMENT",
                batch_index=batch_index,
                chunk_id=chunk_id,
            )
        d = float(val)
        if not math.isfinite(d):
            raise _reject(
                EmbeddingRejectionCode.VECTOR_NONFINITE_OR_ZERO,
                "NONFINITE_RAW_VECTOR_ELEMENT",
                batch_index=batch_index,
                chunk_id=chunk_id,
            )
        doubles.append(d)
        sq_sum += d * d

    raw_norm = math.sqrt(sq_sum)
    if raw_norm == 0.0 or not math.isfinite(raw_norm):
        raise _reject(
            EmbeddingRejectionCode.VECTOR_NONFINITE_OR_ZERO,
            "ZERO_OR_NONFINITE_RAW_VECTOR_NORM",
            batch_index=batch_index,
            chunk_id=chunk_id,
        )

    # Ordered double-precision division -> binary32 ties-to-even, canonicalizing -0.0 to +0.0
    packed_parts: list[bytes] = []
    f32_values: list[float] = []
    for d in doubles:
        normed = d / raw_norm
        try:
            b = struct.pack("<f", normed)
        except OverflowError as exc:
            raise _reject(
                EmbeddingRejectionCode.VECTOR_NONFINITE_OR_ZERO,
                "FLOAT32_OVERFLOW_DURING_CANONICALIZATION",
                batch_index=batch_index,
                chunk_id=chunk_id,
            ) from exc
        if b == _NEGATIVE_ZERO_F32_BYTES:
            b = _POSITIVE_ZERO_F32_BYTES
        f32 = struct.unpack("<f", b)[0]
        if not math.isfinite(f32):
            raise _reject(
                EmbeddingRejectionCode.VECTOR_NONFINITE_OR_ZERO,
                "NONFINITE_FLOAT32_ELEMENT",
                batch_index=batch_index,
                chunk_id=chunk_id,
            )
        packed_parts.append(b)
        f32_values.append(f32)

    try:
        verified_norm = verify_l2_unit_norm(f32_values, cfg)
    except KnowledgeConfigError as exc:
        raise _reject(
            EmbeddingRejectionCode.VECTOR_NORM_OUT_OF_TOLERANCE,
            "FLOAT32_L2_NORM_VERIFICATION_FAILED",
            batch_index=batch_index,
            chunk_id=chunk_id,
        ) from exc

    fp32_bytes = b"".join(packed_parts)
    return CanonicalDenseVector(
        values=tuple(f32_values),
        fp32_le_bytes=fp32_bytes,
        vector_sha256=hashlib.sha256(fp32_bytes).hexdigest(),
        l2_norm=verified_norm,
        dimension=dim,
    )


def compare_dense_vectors_reproducibility(
    vec_a: CanonicalDenseVector,
    vec_b: CanonicalDenseVector,
    *,
    mode: Literal["same_profile", "cross_qualified_cpu"] = "same_profile",
) -> VectorReproducibilityReport:
    """Verify two canonical dense vectors satisfy D65-05 element-diff and cosine tolerances."""
    if vec_a.dimension != vec_b.dimension:
        raise _reject(
            EmbeddingRejectionCode.VECTOR_DIMENSION_MISMATCH,
            "REPRODUCIBILITY_DIMENSION_MISMATCH",
        )
    max_abs_threshold = (
        SAME_PROFILE_MAX_ABS_DIFF
        if mode == "same_profile"
        else CROSS_QUALIFIED_CPU_MAX_ABS_DIFF
    )
    dot = 0.0
    na = 0.0
    nb = 0.0
    max_abs = 0.0
    for a, b in zip(vec_a.values, vec_b.values, strict=True):
        diff = abs(a - b)
        if diff > max_abs:
            max_abs = diff
        dot += a * b
        na += a * a
        nb += b * b
    denom = math.sqrt(na) * math.sqrt(nb)
    if denom == 0.0 or not math.isfinite(denom):
        raise _reject(
            EmbeddingRejectionCode.VECTOR_NONFINITE_OR_ZERO,
            "REPRODUCIBILITY_ZERO_NORM",
        )
    cosine = dot / denom
    if max_abs > float(max_abs_threshold) or cosine < float(MIN_REPRODUCIBILITY_COSINE):
        raise _reject(
            EmbeddingRejectionCode.REPRODUCIBILITY_DRIFT_EXCEEDED,
            f"DRIFT_MODE_{mode.upper()}_EXCEEDED",
        )
    return VectorReproducibilityReport(
        mode=mode,
        max_abs_diff=max_abs,
        cosine_similarity=cosine,
        max_abs_threshold=max_abs_threshold,
        min_cosine_threshold=MIN_REPRODUCIBILITY_COSINE,
        passed=True,
    )


# ============================================================================
# HOST RESOURCE PROBE, DEADLINE BUDGET & RUNTIME PORTS (D65-03)
# ============================================================================


@dataclass(frozen=True, slots=True)
class HostResourceSnapshot:
    """Point-in-time host RAM, worker RSS, and cache-drive headroom measurement."""

    available_ram_mib: float
    total_ram_mib: float
    cache_drive_free_gib: float
    worker_rss_mib: float


class HostResourceProbePort(Protocol):
    """Typed seam for host memory and cache-disk headroom checks."""

    def snapshot(self, cache_root: Path) -> HostResourceSnapshot: ...


class OSHostResourceProbe:
    """Default OS resource probe reading real Windows/POSIX memory, RSS, and cache-drive stats."""

    def snapshot(self, cache_root: Path) -> HostResourceSnapshot:
        du = shutil.disk_usage(str(cache_root))
        free_gib = du.free / float(1024**3)
        avail_mib, total_mib = self._read_ram_mib()
        rss_mib = self._read_process_rss_mib()
        return HostResourceSnapshot(
            available_ram_mib=avail_mib,
            total_ram_mib=total_mib,
            cache_drive_free_gib=free_gib,
            worker_rss_mib=rss_mib,
        )

    @staticmethod
    def _read_ram_mib() -> tuple[float, float]:
        if os.name == "nt":
            win_dll = getattr(ctypes, "WinDLL", None)
            if win_dll is None:
                return 0.0, 0.0

            class _MEMSTAT(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            ms = _MEMSTAT()
            ms.dwLength = ctypes.sizeof(ms)
            k32 = win_dll("kernel32", use_last_error=True)
            if not k32.GlobalMemoryStatusEx(ctypes.byref(ms)):
                return 0.0, 0.0
            return ms.ullAvailPhys / float(1024**2), ms.ullTotalPhys / float(1024**2)

        meminfo = Path("/proc/meminfo")
        if meminfo.is_file():
            vals: dict[str, int] = {}
            for line in meminfo.read_text(
                encoding="ascii", errors="ignore"
            ).splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    parts = v.strip().split()
                    if parts and parts[0].isdigit():
                        vals[k.strip()] = int(parts[0])
            total_kb = vals.get("MemTotal", 0)
            avail_kb = vals.get("MemAvailable", vals.get("MemFree", 0))
            return avail_kb / 1024.0, total_kb / 1024.0
        return 0.0, 0.0

    @staticmethod
    def _read_process_rss_mib() -> float:
        if os.name == "nt":
            win_dll = getattr(ctypes, "WinDLL", None)
            if win_dll is None:
                return 0.0

            class _PMC(ctypes.Structure):
                _fields_ = [
                    ("cb", ctypes.c_ulong),
                    ("PageFaultCount", ctypes.c_ulong),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            pmc = _PMC()
            pmc.cb = ctypes.sizeof(pmc)
            k32 = win_dll("kernel32", use_last_error=True)
            k32.GetCurrentProcess.restype = ctypes.c_void_p
            k32.K32GetProcessMemoryInfo.argtypes = [
                ctypes.c_void_p,
                ctypes.POINTER(_PMC),
                ctypes.c_ulong,
            ]
            k32.K32GetProcessMemoryInfo.restype = ctypes.c_int
            if not k32.K32GetProcessMemoryInfo(
                k32.GetCurrentProcess(), ctypes.byref(pmc), pmc.cb
            ):
                return 0.0
            return float(pmc.WorkingSetSize) / float(1024**2)

        status_path = Path("/proc/self/status")
        if status_path.is_file():
            for line in status_path.read_text(
                encoding="ascii", errors="ignore"
            ).splitlines():
                if line.startswith("VmRSS:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        return int(parts[1]) / 1024.0
        return 0.0


def _validate_host_resource_snapshot(
    snap: Any,
    *,
    batch_index: int | None = None,
) -> HostResourceSnapshot:
    if not isinstance(snap, HostResourceSnapshot):
        raise _reject(
            EmbeddingRejectionCode.HOST_RESOURCE_LIMIT_EXCEEDED,
            "INVALID_HOST_RESOURCE_SNAPSHOT",
            batch_index=batch_index,
        )
    for field_val in (
        snap.available_ram_mib,
        snap.total_ram_mib,
        snap.cache_drive_free_gib,
        snap.worker_rss_mib,
    ):
        if not _is_finite_number(field_val) or float(field_val) < 0.0:
            raise _reject(
                EmbeddingRejectionCode.HOST_RESOURCE_LIMIT_EXCEEDED,
                "NONFINITE_OR_NEGATIVE_HOST_TELEMETRY",
                batch_index=batch_index,
            )
    if float(snap.total_ram_mib) < float(snap.available_ram_mib):
        raise _reject(
            EmbeddingRejectionCode.HOST_RESOURCE_LIMIT_EXCEEDED,
            "INCONSISTENT_HOST_RAM_TELEMETRY",
            batch_index=batch_index,
        )
    return snap


@dataclass(frozen=True, slots=True)
class EmbeddingExecutionBudget:
    """Monotonic job/lease deadline & reserve budget per D65-03 (`KB65-03-03`)."""

    job_started_monotonic: float
    lease_expires_monotonic: float
    job_elapsed_cap_seconds: float = float(JOB_ELAPSED_CAP_SECONDS)
    publication_reserve_seconds: float = float(PUBLICATION_RESERVE_SECONDS)
    max_call_seconds: float = float(MAX_CALL_SECONDS)
    clock_skew_buffer_seconds: float = 0.0

    def _fields_valid(self, now_monotonic: float) -> bool:
        for val in (
            now_monotonic,
            self.job_started_monotonic,
            self.lease_expires_monotonic,
            self.job_elapsed_cap_seconds,
            self.publication_reserve_seconds,
            self.max_call_seconds,
            self.clock_skew_buffer_seconds,
        ):
            if not _is_finite_number(val):
                return False
        if float(now_monotonic) < float(self.job_started_monotonic):
            return False
        if float(self.publication_reserve_seconds) < float(PUBLICATION_RESERVE_SECONDS):
            return False
        if not (
            0.0 < float(self.job_elapsed_cap_seconds) <= float(JOB_ELAPSED_CAP_SECONDS)
        ):
            return False
        if not (0.0 < float(self.max_call_seconds) <= float(MAX_CALL_SECONDS)):
            return False
        if float(self.clock_skew_buffer_seconds) < 0.0:
            return False
        return True

    def remaining_work_seconds(self, now_monotonic: float) -> float:
        """Compute effective remaining work time before DB settlement reserve (fail-closed on invalid/NaN)."""
        if not self._fields_valid(now_monotonic):
            return 0.0
        job_deadline = float(self.job_started_monotonic) + float(
            self.job_elapsed_cap_seconds
        )
        lease_work_deadline = (
            float(self.lease_expires_monotonic)
            - float(self.publication_reserve_seconds)
            - float(self.clock_skew_buffer_seconds)
        )
        if not (math.isfinite(job_deadline) and math.isfinite(lease_work_deadline)):
            return 0.0
        effective_deadline = min(job_deadline, lease_work_deadline)
        rem = effective_deadline - float(now_monotonic)
        return rem if math.isfinite(rem) else 0.0

    def validate_and_remaining_work_seconds(
        self,
        now_monotonic: float,
        *,
        batch_index: int | None = None,
    ) -> float:
        """Validate all D65-03 deadline invariants and return positive remaining work seconds."""
        if not self._fields_valid(now_monotonic):
            raise _reject(
                EmbeddingRejectionCode.DEADLINE_OR_LEASE_EXPIRED,
                "INVALID_OR_NONFINITE_EXECUTION_BUDGET",
                batch_index=batch_index,
            )
        rem = self.remaining_work_seconds(now_monotonic)
        if not math.isfinite(rem) or rem <= 0.0:
            raise _reject(
                EmbeddingRejectionCode.DEADLINE_OR_LEASE_EXPIRED,
                "WORK_DEADLINE_OR_RESERVE_EXPIRED",
                batch_index=batch_index,
            )
        return rem


@dataclass(frozen=True, slots=True)
class OnnxGraphSignature:
    """Expected named IO signature of the pinned dense-only BGE-M3 ONNX graph."""

    input_names: tuple[str, ...]
    output_names: tuple[str, ...]
    dense_output_name: str
    dense_dimension: int = PINNED_BGE_M3_DIMENSION
    exposes_dense_cls_vector: bool = True
    has_unapproved_custom_ops: bool = False


def validate_graph_signature(sig: OnnxGraphSignature) -> None:
    if not isinstance(sig, OnnxGraphSignature):
        raise _reject(
            EmbeddingRejectionCode.GRAPH_IO_MISMATCH,
            "INVALID_GRAPH_SIGNATURE_OBJECT",
        )
    if sig.has_unapproved_custom_ops:
        raise _reject(
            EmbeddingRejectionCode.GRAPH_IO_MISMATCH,
            "UNAPPROVED_CUSTOM_OP_FORBIDDEN",
        )
    if not sig.exposes_dense_cls_vector:
        raise _reject(
            EmbeddingRejectionCode.GRAPH_IO_MISMATCH,
            "DENSE_CLS_OUTPUT_MISSING_OR_LOGITS_ONLY",
        )
    if sig.dense_dimension != PINNED_BGE_M3_DIMENSION:
        raise _reject(
            EmbeddingRejectionCode.VECTOR_DIMENSION_MISMATCH,
            f"GRAPH_OUTPUT_DIM_MUST_BE_{PINNED_BGE_M3_DIMENSION}",
        )
    if "input_ids" not in sig.input_names or "attention_mask" not in sig.input_names:
        raise _reject(
            EmbeddingRejectionCode.GRAPH_IO_MISMATCH,
            "REQUIRED_INPUT_TENSORS_MISSING",
        )
    if sig.dense_output_name not in sig.output_names:
        raise _reject(
            EmbeddingRejectionCode.GRAPH_IO_MISMATCH,
            "DENSE_OUTPUT_NAME_NOT_IN_GRAPH_OUTPUTS",
        )


class EmbeddingRuntimePort(Protocol):
    """Typed embedding execution port (CPUExecutionProvider or deterministic test runtime)."""

    @property
    def execution_provider(self) -> str: ...

    @property
    def graph_signature(self) -> OnnxGraphSignature: ...

    @property
    def is_real_onnx_runtime(self) -> bool: ...

    def embed_padded_batch(
        self,
        padded_input_ids: tuple[tuple[int, ...], ...],
        attention_mask: tuple[tuple[int, ...], ...],
        *,
        timeout_seconds: float,
    ) -> Sequence[Sequence[float]]: ...


_ALLOWED_ONNX_INPUT_NAMES: frozenset[str] = frozenset(
    {"input_ids", "attention_mask", "token_type_ids"}
)
_DISALLOWED_ONNX_OUTPUT_NAMES: frozenset[str] = frozenset(
    {"logits", "lm_head", "token_logits", "lexical_weights", "sparse_weights"}
)


def _inspect_onnx_session_signature(session: Any) -> OnnxGraphSignature:
    """Strictly authenticate ONNX graph inputs, outputs, dtypes, ranks, and 1024-d dense dim."""
    raw_inputs = list(session.get_inputs())
    raw_outputs = list(session.get_outputs())
    if not raw_inputs or not raw_outputs:
        raise _reject(
            EmbeddingRejectionCode.GRAPH_IO_MISMATCH,
            "GRAPH_HAS_NO_INPUTS_OR_OUTPUTS",
        )

    in_names: list[str] = []
    for inp in raw_inputs:
        name = getattr(inp, "name", None)
        inp_type = getattr(inp, "type", None)
        if type(name) is not str or name not in _ALLOWED_ONNX_INPUT_NAMES:  # noqa: E721
            raise _reject(
                EmbeddingRejectionCode.GRAPH_IO_MISMATCH,
                "UNEXPECTED_GRAPH_INPUT_TENSOR",
            )
        if inp_type != "tensor(int64)":
            raise _reject(
                EmbeddingRejectionCode.GRAPH_IO_MISMATCH,
                "INVALID_GRAPH_INPUT_DTYPE",
            )
        in_names.append(name)

    out_names: list[str] = []
    for out in raw_outputs:
        oname = getattr(out, "name", None)
        if type(oname) is not str or not oname:  # noqa: E721
            raise _reject(
                EmbeddingRejectionCode.GRAPH_IO_MISMATCH,
                "INVALID_GRAPH_OUTPUT_NAME",
            )
        out_names.append(oname)

    out0 = raw_outputs[0]
    out0_name = out_names[0]
    if (
        out0_name.lower() in _DISALLOWED_ONNX_OUTPUT_NAMES
        or "logit" in out0_name.lower()
    ):
        raise _reject(
            EmbeddingRejectionCode.GRAPH_IO_MISMATCH,
            "DENSE_CLS_OUTPUT_MISSING_OR_LOGITS_ONLY",
        )
    if getattr(out0, "type", None) != "tensor(float)":
        raise _reject(
            EmbeddingRejectionCode.GRAPH_IO_MISMATCH,
            "GRAPH_OUTPUT_DTYPE_MUST_BE_FLOAT32",
        )
    shape = getattr(out0, "shape", None)
    if (
        isinstance(shape, (str, bytes))
        or not isinstance(shape, Sequence)
        or len(shape) not in (2, 3)
    ):
        raise _reject(
            EmbeddingRejectionCode.GRAPH_IO_MISMATCH,
            "GRAPH_OUTPUT_RANK_MUST_BE_2_OR_3",
        )
    last_dim = shape[-1]
    if not _is_strict_int(last_dim) or last_dim != PINNED_BGE_M3_DIMENSION:
        raise _reject(
            EmbeddingRejectionCode.VECTOR_DIMENSION_MISMATCH,
            f"GRAPH_OUTPUT_DIM_MUST_BE_{PINNED_BGE_M3_DIMENSION}",
        )

    sig = OnnxGraphSignature(
        input_names=tuple(in_names),
        output_names=tuple(out_names),
        dense_output_name=out0_name,
        dense_dimension=int(last_dim),
        exposes_dense_cls_vector=True,
    )
    validate_graph_signature(sig)
    return sig


class OnnxCpuDenseEmbeddingRuntime:
    """Lazy offline ONNX Runtime CPUExecutionProvider adapter (AMD-P1-02/AMD-P1-04 gated).

    Never imports `onnxruntime` at module load time. Authenticates `VerifiedArtifactBundle`,
    host resource floor (`>= 6 GiB` available RAM, `>= 20 GiB` free cache drive), and
    lazy-imports `onnxruntime` only on explicit construction.
    """

    def __init__(
        self,
        verified_bundle: VerifiedArtifactBundle,
        *,
        resource_probe: HostResourceProbePort | None = None,
        require_live_pinned_inventory: bool = True,
    ) -> None:
        if not isinstance(verified_bundle, VerifiedArtifactBundle):
            raise _reject(
                EmbeddingRejectionCode.ARTIFACT_BUNDLE_INVALID,
                "VERIFIED_ARTIFACT_BUNDLE_REQUIRED",
            )
        if (
            require_live_pinned_inventory
            and not verified_bundle.is_live_pinned_8file_inventory
        ):
            raise _reject(
                EmbeddingRejectionCode.ARTIFACT_BUNDLE_INVALID,
                "LIVE_ONNX_REQUIRES_PINNED_8FILE_INVENTORY",
            )
        probe = OSHostResourceProbe() if resource_probe is None else resource_probe
        snap = _validate_host_resource_snapshot(
            probe.snapshot(verified_bundle.bundle_root)
        )
        if snap.available_ram_mib < MIN_AVAILABLE_HOST_RAM_MIB:
            raise _reject(
                EmbeddingRejectionCode.HOST_RESOURCE_LIMIT_EXCEEDED,
                "HOST_AVAILABLE_RAM_BELOW_6GIB_FLOOR",
            )
        if snap.cache_drive_free_gib < MIN_CACHE_DRIVE_FREE_GIB:
            raise _reject(
                EmbeddingRejectionCode.HOST_RESOURCE_LIMIT_EXCEEDED,
                "CACHE_DRIVE_FREE_BELOW_20GIB_FLOOR",
            )
        if snap.worker_rss_mib > MAX_WORKER_RSS_MIB:
            raise _reject(
                EmbeddingRejectionCode.HOST_RESOURCE_LIMIT_EXCEEDED,
                "WORKER_RSS_EXCEEDS_4GIB_CAP",
            )
        try:
            ort = importlib.import_module("onnxruntime")
        except ImportError as exc:
            raise _reject(
                EmbeddingRejectionCode.RUNTIME_DEPENDENCY_DEFERRED,
                "ONNXRUNTIME_NOT_INSTALLED_DEFERRED_TO_AMD_P1_02",
            ) from exc

        sess_opts = ort.SessionOptions()
        sess_opts.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL
        sess_opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_DISABLE_ALL
        sess_opts.intra_op_num_threads = CPU_INTRA_OP_THREADS
        sess_opts.inter_op_num_threads = CPU_INTER_OP_THREADS
        if hasattr(sess_opts, "use_deterministic_compute"):
            sess_opts.use_deterministic_compute = True
        if hasattr(sess_opts, "add_session_config_entry"):
            sess_opts.add_session_config_entry("session.use_deterministic_compute", "1")
        session = ort.InferenceSession(
            str(verified_bundle.onnx_model_path),
            sess_options=sess_opts,
            providers=[ALLOWED_EXECUTION_PROVIDER],
        )
        active_providers = list(session.get_providers())
        if active_providers != [ALLOWED_EXECUTION_PROVIDER]:
            raise _reject(
                EmbeddingRejectionCode.UNAPPROVED_EXECUTION_PROVIDER,
                "SESSION_PROVIDER_FALLBACK_FORBIDDEN",
            )
        sig = _inspect_onnx_session_signature(session)
        self._session: Any = session
        self._signature = sig

    @property
    def execution_provider(self) -> str:
        return ALLOWED_EXECUTION_PROVIDER

    @property
    def graph_signature(self) -> OnnxGraphSignature:
        return self._signature

    @property
    def is_real_onnx_runtime(self) -> bool:
        return True

    def embed_padded_batch(
        self,
        padded_input_ids: tuple[tuple[int, ...], ...],
        attention_mask: tuple[tuple[int, ...], ...],
        *,
        timeout_seconds: float,
    ) -> Sequence[Sequence[float]]:
        if not _is_finite_number(timeout_seconds) or float(timeout_seconds) <= 0.0:
            raise _reject(
                EmbeddingRejectionCode.CALL_TIMEOUT_EXCEEDED,
                "NONPOSITIVE_CALL_TIMEOUT",
            )
        ids_rows = [list(row) for row in padded_input_ids]
        mask_rows = [list(row) for row in attention_mask]
        try:
            np = importlib.import_module("numpy")
        except ImportError:
            np = None

        if np is not None:
            feed: dict[str, Any] = {
                "input_ids": np.asarray(ids_rows, dtype=np.int64),
                "attention_mask": np.asarray(mask_rows, dtype=np.int64),
            }
            if "token_type_ids" in self._signature.input_names:
                feed["token_type_ids"] = np.zeros_like(
                    feed["input_ids"], dtype=np.int64
                )
        else:
            feed = {
                "input_ids": ids_rows,
                "attention_mask": mask_rows,
            }
            if "token_type_ids" in self._signature.input_names:
                feed["token_type_ids"] = [[0] * len(row) for row in padded_input_ids]

        outputs = self._session.run([self._signature.dense_output_name], feed)
        if not outputs:
            raise _reject(
                EmbeddingRejectionCode.PARTIAL_BATCH_FAILURE,
                "ONNX_RUN_RETURNED_NO_OUTPUTS",
            )
        raw_tensor = outputs[0]
        # Extract dense first-token CLS output if 3D [batch, seq, dim], else 2D [batch, dim]
        rows: list[list[float]] = []
        for item in raw_tensor:
            if len(item) == 0:
                raise _reject(
                    EmbeddingRejectionCode.PARTIAL_BATCH_FAILURE,
                    "ONNX_OUTPUT_ROW_EMPTY",
                )
            vec = item[0] if hasattr(item[0], "__len__") else item
            rows.append([float(x) for x in vec])
        return rows


class DeterministicFixtureEmbeddingRuntime:
    """Pure deterministic offline CPU fixture runtime for E1 contract & reproducibility proofs.

    Produces repeatable, order- and batch-size-invariant 1024-d dense vectors from
    exact unpadded token ID sequences so all batching, padding, normalization,
    reproducibility, resource, deadline, and failure paths are verified without
    requiring live ONNX weights or external downloads.
    """

    def __init__(
        self,
        *,
        dimension: int = PINNED_BGE_M3_DIMENSION,
        execution_provider: str = ALLOWED_EXECUTION_PROVIDER,
        graph_signature: OnnxGraphSignature | None = None,
    ) -> None:
        self._dimension = dimension
        self._execution_provider = execution_provider
        self._signature = (
            OnnxGraphSignature(
                input_names=("input_ids", "attention_mask"),
                output_names=("dense_embedding",),
                dense_output_name="dense_embedding",
                dense_dimension=dimension,
                exposes_dense_cls_vector=True,
            )
            if graph_signature is None
            else graph_signature
        )

    @property
    def execution_provider(self) -> str:
        return self._execution_provider

    @property
    def graph_signature(self) -> OnnxGraphSignature:
        return self._signature

    @property
    def is_real_onnx_runtime(self) -> bool:
        return False

    def embed_padded_batch(
        self,
        padded_input_ids: tuple[tuple[int, ...], ...],
        attention_mask: tuple[tuple[int, ...], ...],
        *,
        timeout_seconds: float,
    ) -> Sequence[Sequence[float]]:
        if timeout_seconds <= 0.0:
            raise _reject(
                EmbeddingRejectionCode.CALL_TIMEOUT_EXCEEDED,
                "NONPOSITIVE_CALL_TIMEOUT",
            )
        out: list[list[float]] = []
        for ids_row, mask_row in zip(padded_input_ids, attention_mask, strict=True):
            # Ignore right-padding (mask == 0) so vectors are strictly batch-padding invariant!
            active_ids = [
                tid for tid, m in zip(ids_row, mask_row, strict=True) if m == 1
            ]
            seed_bytes = json.dumps(active_ids, separators=(",", ":")).encode("ascii")
            vec: list[float] = []
            block_idx = 0
            while len(vec) < self._dimension:
                digest = hashlib.sha256(
                    seed_bytes + block_idx.to_bytes(4, "big")
                ).digest()
                for off in range(0, 32, 4):
                    if len(vec) >= self._dimension:
                        break
                    u32 = int.from_bytes(digest[off : off + 4], "big")
                    # Map deterministically into [-1.0, 1.0]
                    vec.append((u32 / 2147483647.5) - 1.0)
                block_idx += 1
            out.append(vec)
        return out


# ============================================================================
# BOUNDED EMBEDDING ADAPTER & IMMUTABLE CAPTURE RECORDS (D65-02 / D65-03)
# ============================================================================


@dataclass(frozen=True, slots=True)
class EmbeddedChunkVectorRecord:
    """Single verified chunk bound to its canonical float32 LE vector and portable content ID."""

    tenant_id: UUID
    source_id: UUID
    document_revision_id: UUID
    chunk_id: UUID
    chunk_text_sha256: str
    vector_content_id: str
    padded_token_count: int
    unpadded_token_count: int
    vector: CanonicalDenseVector


@dataclass(frozen=True, slots=True)
class EmbeddingBatchCapture:
    """Immutable capture of bounded embedding execution over a chunk provenance ledger."""

    schema_version: Literal["phase6-kb65-embedding-capture/1.0"]
    tenant_id: UUID
    ledger_sha256: str
    embedding_model_id: str
    embedding_revision: str
    profile_id: str
    profile_digest: str
    embedding_artifact_sha256: str
    execution_provider: str
    is_real_onnx_qualified: bool
    explicit_empty: bool
    chunk_count: int
    batches_executed: int
    max_batch_sequences_observed: int
    max_padded_tokens_in_batch_observed: int
    total_padded_tokens: int
    vector_buffer_bytes: int
    records: tuple[EmbeddedChunkVectorRecord, ...]
    capture_sha256: str


class PinnedBgeM3EmbeddingAdapter:
    """Bounded, fail-closed embedding adapter bound to a verified offline BGE-M3 artifact bundle.

    Enforces:
    - Exact verified artifact bundle & companion lock before inference.
    - `CPUExecutionProvider` & validated dense graph IO signature only.
    - Sequential UUID-ordered batches (`<= 4` sequences, `<= 2,048` padded tokens,
      right-padded with ID `1` and mask `0`, BOS `0`, EOS `2`).
    - Pre-start and inter-batch host RAM/disk/RSS & deadline/reserve checks.
    - Canonical float32 LE L2 normalization and atomic discard on any timeout or
      partial-batch failure.
    """

    def __init__(
        self,
        *,
        verified_bundle: VerifiedArtifactBundle,
        runtime: EmbeddingRuntimePort,
        policy: KnowledgePolicyConfig | None = None,
        resource_probe: HostResourceProbePort | None = None,
        clock_monotonic: Any = None,
    ) -> None:
        if not isinstance(verified_bundle, VerifiedArtifactBundle):
            raise _reject(
                EmbeddingRejectionCode.ARTIFACT_BUNDLE_INVALID,
                "VERIFIED_ARTIFACT_BUNDLE_REQUIRED",
            )
        self._policy = (
            default_knowledge_policy_config()
            if policy is None
            else validate_knowledge_policy_before_execution(policy)
        )
        self._idx_fp = compute_index_config_fingerprint(self._policy)
        if runtime.execution_provider != ALLOWED_EXECUTION_PROVIDER:
            raise _reject(
                EmbeddingRejectionCode.UNAPPROVED_EXECUTION_PROVIDER,
                "RUNTIME_PROVIDER_MUST_BE_CPU",
            )
        validate_graph_signature(runtime.graph_signature)
        self._bundle = verified_bundle
        self._runtime = runtime
        self._probe: HostResourceProbePort = (
            OSHostResourceProbe() if resource_probe is None else resource_probe
        )
        self._clock = time.monotonic if clock_monotonic is None else clock_monotonic

    @property
    def verified_bundle(self) -> VerifiedArtifactBundle:
        return self._bundle

    @property
    def policy(self) -> KnowledgePolicyConfig:
        return self._policy

    def _check_resources(self, *, is_initial: bool, batch_index: int | None) -> None:
        snap = _validate_host_resource_snapshot(
            self._probe.snapshot(self._bundle.bundle_root),
            batch_index=batch_index,
        )
        if is_initial:
            if snap.available_ram_mib < MIN_AVAILABLE_HOST_RAM_MIB:
                raise _reject(
                    EmbeddingRejectionCode.HOST_RESOURCE_LIMIT_EXCEEDED,
                    "INITIAL_HOST_RAM_BELOW_6GIB_FLOOR",
                    batch_index=batch_index,
                )
            if snap.cache_drive_free_gib < MIN_CACHE_DRIVE_FREE_GIB:
                raise _reject(
                    EmbeddingRejectionCode.HOST_RESOURCE_LIMIT_EXCEEDED,
                    "CACHE_DRIVE_FREE_BELOW_20GIB_FLOOR",
                    batch_index=batch_index,
                )
        else:
            if snap.available_ram_mib < MIN_REMAINING_HOST_RAM_MIB:
                raise _reject(
                    EmbeddingRejectionCode.HOST_RESOURCE_LIMIT_EXCEEDED,
                    "REMAINING_HOST_RAM_BELOW_1536MIB_RESERVE",
                    batch_index=batch_index,
                )
        if snap.worker_rss_mib > MAX_WORKER_RSS_MIB:
            raise _reject(
                EmbeddingRejectionCode.HOST_RESOURCE_LIMIT_EXCEEDED,
                "WORKER_RSS_EXCEEDS_4GIB_CAP",
                batch_index=batch_index,
            )

    def _check_deadline(
        self,
        budget: EmbeddingExecutionBudget,
        *,
        batch_index: int | None,
    ) -> float:
        if not isinstance(budget, EmbeddingExecutionBudget):
            raise _reject(
                EmbeddingRejectionCode.DEADLINE_OR_LEASE_EXPIRED,
                "INVALID_EXECUTION_BUDGET_OBJECT",
                batch_index=batch_index,
            )
        raw_now = self._clock()
        if not _is_finite_number(raw_now):
            raise _reject(
                EmbeddingRejectionCode.DEADLINE_OR_LEASE_EXPIRED,
                "NONFINITE_MONOTONIC_CLOCK",
                batch_index=batch_index,
            )
        rem = budget.validate_and_remaining_work_seconds(
            float(raw_now), batch_index=batch_index
        )
        return min(float(budget.max_call_seconds), rem)

    def _authenticate_tokenizer(
        self,
        tokenizer: TokenizerPort,
        ledger: SourceToChunkProvenanceLedger,
    ) -> None:
        tok_rev = getattr(tokenizer, "tokenizer_revision", None)
        if tok_rev != self._bundle.revision:
            raise _reject(
                EmbeddingRejectionCode.ARTIFACT_DIGEST_MISMATCH,
                "TOKENIZER_REVISION_MISMATCH",
            )
        tok_sha = getattr(tokenizer, "tokenizer_json_sha256", None)
        if tok_sha != ledger.tokenizer_json_sha256:
            raise _reject(
                EmbeddingRejectionCode.ROOT_TOKENIZER_SUBSTITUTION_FORBIDDEN,
                "TOKENIZER_SHA256_MISMATCHES_LEDGER",
            )
        if (
            self._bundle.is_live_pinned_8file_inventory
            and tok_sha != PINNED_BGE_M3_TOKENIZER_JSON_SHA256
        ):
            raise _reject(
                EmbeddingRejectionCode.ROOT_TOKENIZER_SUBSTITUTION_FORBIDDEN,
                "TOKENIZER_SHA256_NOT_PINNED_BGE_M3",
            )
        bos = getattr(tokenizer, "bos_token_id", None)
        eos = getattr(tokenizer, "eos_token_id", None)
        if (
            not _is_strict_int(bos)
            or bos != BOS_TOKEN_ID
            or not _is_strict_int(eos)
            or eos != EOS_TOKEN_ID
        ):
            raise _reject(
                EmbeddingRejectionCode.GRAPH_IO_MISMATCH,
                "INVALID_TOKENIZER_SPECIAL_IDS",
            )

    def embed_chunk_ledger(
        self,
        ledger: SourceToChunkProvenanceLedger,
        *,
        tokenizer: TokenizerPort,
        budget: EmbeddingExecutionBudget | None = None,
    ) -> EmbeddingBatchCapture:
        """Embed all chunks in `ledger` sequentially in canonical chunk UUID order."""
        if not isinstance(ledger, SourceToChunkProvenanceLedger):
            raise _reject(
                EmbeddingRejectionCode.TENANT_OR_CHUNK_MISMATCH,
                "INVALID_PROVENANCE_LEDGER",
            )
        if ledger.tokenizer_revision != self._bundle.revision:
            raise _reject(
                EmbeddingRejectionCode.ARTIFACT_DIGEST_MISMATCH,
                "LEDGER_TOKENIZER_REVISION_MISMATCH",
            )
        self._authenticate_tokenizer(tokenizer, ledger)
        if ledger.explicit_empty:
            if ledger.chunk_count != 0 or ledger.entries or ledger.chunked_documents:
                raise _reject(
                    EmbeddingRejectionCode.TENANT_OR_CHUNK_MISMATCH,
                    "EXPLICIT_EMPTY_LEDGER_HAS_CHUNKS",
                )
            empty_sha = _kb65_hash(
                "embedding-capture",
                [
                    str(ledger.tenant_id),
                    ledger.ledger_sha256,
                    self._bundle.embedding_artifact_sha256,
                    self._bundle.profile_digest,
                    True,
                    [],
                ],
            )
            return EmbeddingBatchCapture(
                schema_version=EMBEDDING_CAPTURE_SCHEMA_VERSION,
                tenant_id=ledger.tenant_id,
                ledger_sha256=ledger.ledger_sha256,
                embedding_model_id=self._bundle.repo_id,
                embedding_revision=self._bundle.revision,
                profile_id=self._bundle.profile_id,
                profile_digest=self._bundle.profile_digest,
                embedding_artifact_sha256=self._bundle.embedding_artifact_sha256,
                execution_provider=self._runtime.execution_provider,
                is_real_onnx_qualified=self._runtime.is_real_onnx_runtime,
                explicit_empty=True,
                chunk_count=0,
                batches_executed=0,
                max_batch_sequences_observed=0,
                max_padded_tokens_in_batch_observed=0,
                total_padded_tokens=0,
                vector_buffer_bytes=0,
                records=(),
                capture_sha256=empty_sha,
            )

        if ledger.chunk_count <= 0 or not ledger.entries:
            raise _reject(
                EmbeddingRejectionCode.TENANT_OR_CHUNK_MISMATCH,
                "IMPLICIT_EMPTY_LEDGER_FORBIDDEN",
            )

        # Pre-compute total vector buffer footprint before any inference
        vector_bytes_per_chunk = self._policy.embedding.dimension * 4
        planned_buffer_bytes = ledger.chunk_count * vector_bytes_per_chunk
        if planned_buffer_bytes > MAX_VECTOR_BUFFER_BYTES:
            raise _reject(
                EmbeddingRejectionCode.VECTOR_BUFFER_LIMIT_EXCEEDED,
                "PLANNED_VECTOR_BUFFER_EXCEEDS_16MIB",
            )

        now0 = float(self._clock())
        eff_budget = (
            EmbeddingExecutionBudget(
                job_started_monotonic=now0,
                lease_expires_monotonic=now0 + float(LEASE_SECONDS),
            )
            if budget is None
            else budget
        )
        self._check_resources(is_initial=True, batch_index=None)
        self._check_deadline(eff_budget, batch_index=None)

        # Map chunks and sort strictly by canonical chunk UUID ascending (D65-03)
        chunk_lookup = {
            rec.chunk_contract.chunk_id: (cdoc.admitted_unit, rec)
            for cdoc in ledger.chunked_documents
            for rec in cdoc.chunks
        }
        if len(chunk_lookup) != ledger.chunk_count:
            raise _reject(
                EmbeddingRejectionCode.TENANT_OR_CHUNK_MISMATCH,
                "LEDGER_CHUNK_COUNT_MISMATCH",
            )
        ordered_chunk_ids = sorted(chunk_lookup.keys(), key=str)

        # Tokenize each chunk with exact BOS=0 / EOS=2 envelope and verify <= 512 tokens
        encoded_items: list[tuple[UUID, Any, Any, tuple[int, ...]]] = []
        for cid in ordered_chunk_ids:
            unit, rec = chunk_lookup[cid]
            chk = rec.chunk_contract
            if chk.tenant_id != ledger.tenant_id:
                raise _reject(
                    EmbeddingRejectionCode.TENANT_OR_CHUNK_MISMATCH,
                    "CHUNK_TENANT_MISMATCHES_LEDGER",
                    chunk_id=str(cid),
                )
            token_ids = tokenizer.encode_window_with_specials(chk.chunk_text)
            if (
                isinstance(token_ids, (str, bytes))
                or not isinstance(token_ids, Sequence)
                or len(token_ids) < 3
                or not all(_is_strict_int(t) and t >= 0 for t in token_ids)
                or token_ids[0] != BOS_TOKEN_ID
                or token_ids[-1] != EOS_TOKEN_ID
                or PADDING_TOKEN_ID in token_ids[1:-1]
            ):
                raise _reject(
                    EmbeddingRejectionCode.GRAPH_IO_MISMATCH,
                    "INVALID_SPECIAL_TOKEN_ENVELOPE",
                    chunk_id=str(cid),
                )
            if len(token_ids) > MAX_SEQUENCE_TOKENS:
                raise _reject(
                    EmbeddingRejectionCode.BATCH_BUDGET_EXCEEDED,
                    "SEQUENCE_EXCEEDS_512_TOKENS",
                    chunk_id=str(cid),
                )
            encoded_items.append((cid, unit, rec, tuple(token_ids)))

        # Partition into bounded sequential batches (<= 4 sequences AND <= 2,048 padded tokens)
        batches: list[list[tuple[UUID, Any, Any, tuple[int, ...]]]] = []
        cur_batch: list[tuple[UUID, Any, Any, tuple[int, ...]]] = []
        for item in encoded_items:
            candidate = [*cur_batch, item]
            cand_max_len = max(len(x[3]) for x in candidate)
            cand_padded = len(candidate) * cand_max_len
            if cur_batch and (
                len(candidate) > MAX_BATCH_SEQUENCES
                or cand_padded > MAX_PADDED_TOKENS_PER_BATCH
            ):
                batches.append(cur_batch)
                cur_batch = [item]
            else:
                cur_batch = candidate
        if cur_batch:
            batches.append(cur_batch)

        records: list[EmbeddedChunkVectorRecord] = []
        total_padded_tokens = 0
        max_seqs_obs = 0
        max_padded_obs = 0

        for b_idx, batch_items in enumerate(batches):
            if b_idx > 0:
                self._check_resources(is_initial=False, batch_index=b_idx)
            call_timeout = self._check_deadline(eff_budget, batch_index=b_idx)

            pad_len = max(len(x[3]) for x in batch_items)
            padded_total = len(batch_items) * pad_len
            if (
                len(batch_items) > MAX_BATCH_SEQUENCES
                or padded_total > MAX_PADDED_TOKENS_PER_BATCH
            ):
                raise _reject(
                    EmbeddingRejectionCode.BATCH_BUDGET_EXCEEDED,
                    "BATCH_SEQ_OR_PADDED_TOKEN_CAP_EXCEEDED",
                    batch_index=b_idx,
                )

            padded_ids: list[tuple[int, ...]] = []
            masks: list[tuple[int, ...]] = []
            for _cid, _unit, _rec, tids in batch_items:
                pad_n = pad_len - len(tids)
                padded_ids.append(tids + (PADDING_TOKEN_ID,) * pad_n)
                masks.append((1,) * len(tids) + (0,) * pad_n)

            t_start = float(self._clock())
            try:
                raw_outputs = self._runtime.embed_padded_batch(
                    tuple(padded_ids),
                    tuple(masks),
                    timeout_seconds=call_timeout,
                )
            except EmbeddingAdapterError:
                raise
            except TimeoutError as exc:
                raise _reject(
                    EmbeddingRejectionCode.CALL_TIMEOUT_EXCEEDED,
                    "RUNTIME_BATCH_TIMEOUT",
                    batch_index=b_idx,
                ) from exc
            except MemoryError as exc:
                raise _reject(
                    EmbeddingRejectionCode.HOST_RESOURCE_LIMIT_EXCEEDED,
                    "RUNTIME_WORKER_OOM",
                    batch_index=b_idx,
                ) from exc
            except Exception as exc:
                # Discard all prior batch outputs atomically; never leak raw text
                raise _reject(
                    EmbeddingRejectionCode.PARTIAL_BATCH_FAILURE,
                    f"RUNTIME_EXECUTION_ERROR_{type(exc).__name__.upper()}",
                    batch_index=b_idx,
                ) from exc

            elapsed = float(self._clock()) - t_start
            if elapsed > call_timeout:
                raise _reject(
                    EmbeddingRejectionCode.CALL_TIMEOUT_EXCEEDED,
                    "BATCH_CALL_EXCEEDED_TIMEOUT_BOUND",
                    batch_index=b_idx,
                )

            if (
                isinstance(raw_outputs, (str, bytes))
                or not isinstance(raw_outputs, Sequence)
                or len(raw_outputs) != len(batch_items)
            ):
                got = len(raw_outputs) if isinstance(raw_outputs, Sequence) else -1
                raise _reject(
                    EmbeddingRejectionCode.PARTIAL_BATCH_FAILURE,
                    f"OUTPUT_COUNT_{got}_MISMATCHES_BATCH_{len(batch_items)}",
                    batch_index=b_idx,
                )

            for (cid, unit, rec, tids), raw_vec in zip(
                batch_items, raw_outputs, strict=True
            ):
                chk = rec.chunk_contract
                canon_vec = canonicalize_dense_vector_fp32(
                    raw_vec,
                    policy=self._policy,
                    batch_index=b_idx,
                    chunk_id=str(cid),
                )
                vec_content_id = compute_vector_content_id(
                    tenant_id=chk.tenant_id,
                    chunk_id=chk.chunk_id,
                    chunk_text_sha256=chk.chunk_text_sha256,
                    embedding_artifact_sha256=self._bundle.embedding_artifact_sha256,
                    index_config_fingerprint=self._idx_fp,
                )
                records.append(
                    EmbeddedChunkVectorRecord(
                        tenant_id=chk.tenant_id,
                        source_id=unit.source_contract.source_id,
                        document_revision_id=chk.document_revision_id,
                        chunk_id=chk.chunk_id,
                        chunk_text_sha256=chk.chunk_text_sha256,
                        vector_content_id=vec_content_id,
                        padded_token_count=pad_len,
                        unpadded_token_count=len(tids),
                        vector=canon_vec,
                    )
                )

            total_padded_tokens += padded_total
            max_seqs_obs = max(max_seqs_obs, len(batch_items))
            max_padded_obs = max(max_padded_obs, padded_total)

        vector_buffer_bytes = sum(len(r.vector.fp32_le_bytes) for r in records)
        if vector_buffer_bytes > MAX_VECTOR_BUFFER_BYTES:
            raise _reject(
                EmbeddingRejectionCode.VECTOR_BUFFER_LIMIT_EXCEEDED,
                "ACTUAL_VECTOR_BUFFER_EXCEEDS_16MIB",
            )

        capture_rows = [
            [
                str(r.chunk_id),
                r.chunk_text_sha256,
                r.vector_content_id,
                r.vector.vector_sha256,
            ]
            for r in records
        ]
        capture_sha = _kb65_hash(
            "embedding-capture",
            [
                str(ledger.tenant_id),
                ledger.ledger_sha256,
                self._bundle.embedding_artifact_sha256,
                self._bundle.profile_digest,
                False,
                capture_rows,
            ],
        )
        return EmbeddingBatchCapture(
            schema_version=EMBEDDING_CAPTURE_SCHEMA_VERSION,
            tenant_id=ledger.tenant_id,
            ledger_sha256=ledger.ledger_sha256,
            embedding_model_id=self._bundle.repo_id,
            embedding_revision=self._bundle.revision,
            profile_id=self._bundle.profile_id,
            profile_digest=self._bundle.profile_digest,
            embedding_artifact_sha256=self._bundle.embedding_artifact_sha256,
            execution_provider=self._runtime.execution_provider,
            is_real_onnx_qualified=self._runtime.is_real_onnx_runtime,
            explicit_empty=False,
            chunk_count=len(records),
            batches_executed=len(batches),
            max_batch_sequences_observed=max_seqs_obs,
            max_padded_tokens_in_batch_observed=max_padded_obs,
            total_padded_tokens=total_padded_tokens,
            vector_buffer_bytes=vector_buffer_bytes,
            records=tuple(records),
            capture_sha256=capture_sha,
        )
