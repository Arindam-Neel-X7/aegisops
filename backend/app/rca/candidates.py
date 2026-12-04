"""Bounded RCA candidate-generation contracts and deterministic engine (Tasks 5.5-C1 & 5.5-T1).

Reuses frozen CandidateCause and RCAPath wire contracts from app.rca.models without
amending frozen Phase 5.2-5.4 production modules. Keeps generation completeness
strictly separate from later analysis verdicts, scoring, and confidence.

Pure domain module: no scoring, no confidence, no ranking/explanation, no I/O,
no wall-clock/RNG, and no truth-sidecar or simulator-catalogue imports.
"""

from __future__ import annotations

import hashlib
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType
from typing import Annotated, Any, Literal, TypeVar
from uuid import UUID

from pydantic import BaseModel, Field, ValidationError, field_validator, model_validator

from app.correlation.blast_radius import (
    BlastRadiusLimitError,
    _canonical_bytes,
    _decode_object,
    _fresh,
)
from app.rca.config import (
    MAX_APPROVED_CANDIDATES,
    MAX_APPROVED_EVIDENCE_ITEMS,
    MAX_APPROVED_HOPS,
    MAX_APPROVED_TOPOLOGY_PATHS,
    CauseCategory,
    RCAProviderId,
    SymptomCategory,
    SymptomRole,
    compute_policy_fingerprint,
    validate_safe_rca_text,
)
from app.rca.context import (
    AdmittedGraphContext,
    RCAContextAssemblyResult,
    compute_admitted_context_fingerprint,
)
from app.rca.errors import RCAContractError, RCALimitError
from app.rca.identity import compute_context_fingerprint, derive_candidate_id
from app.rca.models import (
    MAX_ANALYSIS_BYTES,
    CandidateCause,
    CanonicalUUID,
    Contract,
    EvidenceItem,
    FailureCode,
    Fingerprint,
    Identifier,
    RCAContextSnapshot,
    RCAFailure,
    RCAPath,
)
from app.simulator.interfaces import DependencyType

SUPPORTED_CANDIDATE_GENERATION_SCHEMA_VERSION: Literal[
    "rca-candidate-generation/1.0"
] = "rca-candidate-generation/1.0"
MAX_DISPOSITION_INCLUDED_ENTRIES: int = MAX_APPROVED_CANDIDATES
MAX_DISPOSITION_EXCLUDED_ENTRIES: int = 128
MAX_CANDIDATE_GENERATION_BYTES: int = MAX_ANALYSIS_BYTES

_T = TypeVar("_T")
_CAUSE_CATEGORY_VALUES: frozenset[str] = frozenset(c.value for c in CauseCategory)
_ALLOWED_CANDIDATE_FAILURE_CODES: frozenset[FailureCode] = frozenset(
    (
        FailureCode.INVALID_HANDOFF,
        FailureCode.TOPOLOGY_MISMATCH,
        FailureCode.LIMIT_EXCEEDED,
    )
)


def _validate_candidate_failure(
    failure: RCAFailure, *, require_limit_code: bool = False
) -> RCAFailure:
    if type(failure) is not RCAFailure:
        raise ValueError("RCAFailure instance required")
    fresh = _fresh(failure, RCAFailure)
    if fresh.stage != "CANDIDATES" or fresh.recoverable:
        raise ValueError(
            "Candidate generation failure must use stage='CANDIDATES' and recoverable=False"
        )
    if require_limit_code:
        if fresh.code != FailureCode.LIMIT_EXCEEDED:
            raise ValueError("Candidate limit failure must use code=LIMIT_EXCEEDED")
    elif fresh.code not in _ALLOWED_CANDIDATE_FAILURE_CODES:
        raise ValueError(
            "Candidate generation failure code must be INVALID_HANDOFF, TOPOLOGY_MISMATCH, or LIMIT_EXCEEDED"
        )
    return fresh


class RCACandidateGenerationError(RCAContractError):
    """Typed RCA candidate-generation contract error carrying an immutable RCAFailure (CR-55-01)."""

    def __init__(self, message: str, *, failure: RCAFailure) -> None:
        fresh = _validate_candidate_failure(failure, require_limit_code=False)
        super().__init__(message)
        self._failure = fresh

    @property
    def failure(self) -> RCAFailure:
        return self._failure


class RCACandidateLimitError(RCALimitError):
    """Typed RCA candidate-generation limit error carrying an immutable RCAFailure (CR-55-01)."""

    def __init__(self, message: str, *, failure: RCAFailure) -> None:
        fresh = _validate_candidate_failure(failure, require_limit_code=True)
        super().__init__(message)
        self._failure = fresh

    @property
    def failure(self) -> RCAFailure:
        return self._failure


class CandidateExclusionReason(StrEnum):
    """Closed 10-value candidate and service exclusion reason vocabulary (A1-R2 D55-09)."""

    EXCLUDED_SERVICE_TYPE = "EXCLUDED_SERVICE_TYPE"
    SERVICE_ABSENT_FROM_TOPOLOGY = "SERVICE_ABSENT_FROM_TOPOLOGY"
    NOT_REACHABLE_DOWNSTREAM_WITHIN_HOPS = "NOT_REACHABLE_DOWNSTREAM_WITHIN_HOPS"
    REACHABLE_SERVICE_CAP_EXCEEDED = "REACHABLE_SERVICE_CAP_EXCEEDED"
    NO_COMPATIBLE_SYMPTOM_OBSERVED = "NO_COMPATIBLE_SYMPTOM_OBSERVED"
    COUNTEREVIDENCE_ONLY = "COUNTEREVIDENCE_ONLY"
    REDACTED_OR_UNAVAILABLE_ONLY = "REDACTED_OR_UNAVAILABLE_ONLY"
    UNCLASSIFIED_ONLY_DEFERRED_TO_SPECIFIC_CAUSES = (
        "UNCLASSIFIED_ONLY_DEFERRED_TO_SPECIFIC_CAUSES"
    )
    CANDIDATE_CAP_EXCEEDED = "CANDIDATE_CAP_EXCEEDED"
    PATH_CAP_EXCEEDED = "PATH_CAP_EXCEEDED"


class CandidateTruncationReason(StrEnum):
    """Closed 7-value candidate generation truncation reason vocabulary (A1-R2 D55-07/D55-09)."""

    PHASE4_TOPOLOGY_TRUNCATED = "PHASE4_TOPOLOGY_TRUNCATED"
    CONTEXT_ELIGIBLE_SERVICES_TRUNCATED = "CONTEXT_ELIGIBLE_SERVICES_TRUNCATED"
    CONTEXT_PROVIDER_TRUNCATED = "CONTEXT_PROVIDER_TRUNCATED"
    REACHABLE_SERVICE_CAP = "REACHABLE_SERVICE_CAP"
    CANDIDATE_CAP = "CANDIDATE_CAP"
    GRAPH_PATH_ENUMERATION_CAP = "GRAPH_PATH_ENUMERATION_CAP"
    GLOBAL_PATH_CAP = "GLOBAL_PATH_CAP"


class CandidateAssumptionKey(StrEnum):
    """Closed 8-template unresolved_assumptions key registry (A1-R2 D55-10)."""

    ASSUMP_NONMEMBER_DEPENDENCY = "ASSUMP_NONMEMBER_DEPENDENCY"
    ASSUMP_TOPOLOGY_ONLY = "ASSUMP_TOPOLOGY_ONLY"
    ASSUMP_UNCLASSIFIED_SYMPTOMS = "ASSUMP_UNCLASSIFIED_SYMPTOMS"
    ASSUMP_COUNTEREVIDENCE_ONLY = "ASSUMP_COUNTEREVIDENCE_ONLY"
    ASSUMP_REDACTED_OR_UNAVAILABLE = "ASSUMP_REDACTED_OR_UNAVAILABLE"
    ASSUMP_TOPOLOGY_STALE = "ASSUMP_TOPOLOGY_STALE"
    ASSUMP_PARTIAL_PROVIDER_COVERAGE = "ASSUMP_PARTIAL_PROVIDER_COVERAGE"
    ASSUMP_TRUNCATED_UNIVERSE = "ASSUMP_TRUNCATED_UNIVERSE"


UNRESOLVED_ASSUMPTION_TEMPLATES: Mapping[CandidateAssumptionKey, str] = (
    MappingProxyType(
        {
            CandidateAssumptionKey.ASSUMP_NONMEMBER_DEPENDENCY: (
                "Candidate is a nonmember downstream dependency; causal attribution "
                "requires corroborating evidence scoring."
            ),
            CandidateAssumptionKey.ASSUMP_TOPOLOGY_ONLY: (
                "No compatible operational symptom observed for this incident; "
                "topology-only member fallback candidate."
            ),
            CandidateAssumptionKey.ASSUMP_UNCLASSIFIED_SYMPTOMS: (
                "Only unclassified operational symptoms observed; specific cause "
                "category remains undetermined."
            ),
            CandidateAssumptionKey.ASSUMP_COUNTEREVIDENCE_ONLY: (
                "Only healthy counterevidence was observed without a compatible "
                "symptom for any specific cause."
            ),
            CandidateAssumptionKey.ASSUMP_REDACTED_OR_UNAVAILABLE: (
                "Redacted or unavailable evidence was excluded from direct "
                "operational support."
            ),
            CandidateAssumptionKey.ASSUMP_TOPOLOGY_STALE: (
                "Pinned topology snapshot was stale or unavailable; candidate "
                "cannot establish a complete conclusion."
            ),
            CandidateAssumptionKey.ASSUMP_PARTIAL_PROVIDER_COVERAGE: (
                "One or more enabled telemetry providers were unavailable; "
                "supporting or contradictory evidence may be missing."
            ),
            CandidateAssumptionKey.ASSUMP_TRUNCATED_UNIVERSE: (
                "Candidate service traversal or path enumeration was truncated by "
                "policy bounds; candidate set may be incomplete."
            ),
        }
    )
)

_T_NONMEMBER: str = UNRESOLVED_ASSUMPTION_TEMPLATES[
    CandidateAssumptionKey.ASSUMP_NONMEMBER_DEPENDENCY
]
_T_TOPOLOGY_ONLY: str = UNRESOLVED_ASSUMPTION_TEMPLATES[
    CandidateAssumptionKey.ASSUMP_TOPOLOGY_ONLY
]
_T_UNCLASSIFIED: str = UNRESOLVED_ASSUMPTION_TEMPLATES[
    CandidateAssumptionKey.ASSUMP_UNCLASSIFIED_SYMPTOMS
]
_T_COUNTER_ONLY: str = UNRESOLVED_ASSUMPTION_TEMPLATES[
    CandidateAssumptionKey.ASSUMP_COUNTEREVIDENCE_ONLY
]
_T_REDACTED: str = UNRESOLVED_ASSUMPTION_TEMPLATES[
    CandidateAssumptionKey.ASSUMP_REDACTED_OR_UNAVAILABLE
]
_T_TOPO_STALE: str = UNRESOLVED_ASSUMPTION_TEMPLATES[
    CandidateAssumptionKey.ASSUMP_TOPOLOGY_STALE
]
_T_PARTIAL_PROVIDER: str = UNRESOLVED_ASSUMPTION_TEMPLATES[
    CandidateAssumptionKey.ASSUMP_PARTIAL_PROVIDER_COVERAGE
]
_T_TRUNCATED: str = UNRESOLVED_ASSUMPTION_TEMPLATES[
    CandidateAssumptionKey.ASSUMP_TRUNCATED_UNIVERSE
]
_ALLOWED_ASSUMPTION_TEXTS: frozenset[str] = frozenset(
    UNRESOLVED_ASSUMPTION_TEMPLATES.values()
)
_UNKNOWN_ONLY_ASSUMPTION_TEXTS: frozenset[str] = frozenset(
    (_T_TOPOLOGY_ONLY, _T_UNCLASSIFIED, _T_COUNTER_ONLY)
)
_UNCLASSIFIED_CATEGORIES: frozenset[str] = frozenset(
    (
        SymptomCategory.SYMPTOM_UNCLASSIFIED.value,
        SymptomCategory.LOG_UNCLASSIFIED.value,
    )
)

_CANDIDATE_LEVEL_EXCLUSION_REASONS: frozenset[CandidateExclusionReason] = frozenset(
    (
        CandidateExclusionReason.CANDIDATE_CAP_EXCEEDED,
        CandidateExclusionReason.PATH_CAP_EXCEEDED,
    )
)

_ALLOWED_REASONS_BY_PRIORITY: Mapping[int, frozenset[CandidateExclusionReason]] = (
    MappingProxyType(
        {
            1: frozenset(
                (
                    CandidateExclusionReason.EXCLUDED_SERVICE_TYPE,
                    CandidateExclusionReason.REACHABLE_SERVICE_CAP_EXCEEDED,
                )
            ),
            2: frozenset(
                (
                    CandidateExclusionReason.SERVICE_ABSENT_FROM_TOPOLOGY,
                    CandidateExclusionReason.EXCLUDED_SERVICE_TYPE,
                    CandidateExclusionReason.NOT_REACHABLE_DOWNSTREAM_WITHIN_HOPS,
                    CandidateExclusionReason.REACHABLE_SERVICE_CAP_EXCEEDED,
                )
            ),
            3: frozenset(
                (
                    CandidateExclusionReason.CANDIDATE_CAP_EXCEEDED,
                    CandidateExclusionReason.PATH_CAP_EXCEEDED,
                    CandidateExclusionReason.UNCLASSIFIED_ONLY_DEFERRED_TO_SPECIFIC_CAUSES,
                    CandidateExclusionReason.COUNTEREVIDENCE_ONLY,
                    CandidateExclusionReason.REDACTED_OR_UNAVAILABLE_ONLY,
                    CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED,
                )
            ),
            4: frozenset(
                (
                    CandidateExclusionReason.EXCLUDED_SERVICE_TYPE,
                    CandidateExclusionReason.REACHABLE_SERVICE_CAP_EXCEEDED,
                )
            ),
            5: frozenset(
                (
                    CandidateExclusionReason.NOT_REACHABLE_DOWNSTREAM_WITHIN_HOPS,
                    CandidateExclusionReason.EXCLUDED_SERVICE_TYPE,
                )
            ),
        }
    )
)

_TRAVERSAL_TRUNCATION_REASONS: frozenset[CandidateTruncationReason] = frozenset(
    (
        CandidateTruncationReason.PHASE4_TOPOLOGY_TRUNCATED,
        CandidateTruncationReason.CONTEXT_ELIGIBLE_SERVICES_TRUNCATED,
        CandidateTruncationReason.REACHABLE_SERVICE_CAP,
    )
)

_PATH_TRUNCATION_REASONS: frozenset[CandidateTruncationReason] = frozenset(
    (
        CandidateTruncationReason.GRAPH_PATH_ENUMERATION_CAP,
        CandidateTruncationReason.GLOBAL_PATH_CAP,
    )
)


def _require_strictly_ordered_unique(
    values: tuple[_T, ...],
    key: Callable[[_T], Any],
    *,
    field_name: str,
) -> tuple[_T, ...]:
    keys = [key(v) for v in values]
    if len(keys) != len(set(keys)):
        raise ValueError(f"Duplicate canonical key in {field_name}")
    if keys != sorted(keys):
        raise ValueError(f"{field_name} must be in canonical sorted order")
    return values


def _has_cause(
    exc: BaseException, target_types: tuple[type[BaseException], ...]
) -> bool:
    seen: set[int] = set()
    stack: list[BaseException] = [exc]
    while stack:
        cursor = stack.pop()
        if id(cursor) in seen:
            continue
        seen.add(id(cursor))
        if isinstance(cursor, target_types):
            return True
        if isinstance(cursor, ValidationError):
            for err in cursor.errors():
                ctx = err.get("ctx")
                if isinstance(ctx, dict):
                    inner = ctx.get("error")
                    if isinstance(inner, BaseException):
                        stack.append(inner)
        if cursor.__cause__ is not None:
            stack.append(cursor.__cause__)
        if cursor.__context__ is not None:
            stack.append(cursor.__context__)
    return False


def _assert_clean_model_tree(
    item: Any, ancestors: frozenset[int] = frozenset()
) -> None:
    if isinstance(item, (BaseModel, tuple, list, dict)):
        if id(item) in ancestors:
            raise ValueError("Cyclic contract value")
        ancestors = ancestors | {id(item)}
    if isinstance(item, BaseModel):
        fields = type(item).model_fields
        if set(item.__dict__) != set(fields) or item.__pydantic_extra__:
            raise ValueError("Missing or undeclared model fields")
        for key in fields:
            _assert_clean_model_tree(item.__dict__[key], ancestors)
    elif isinstance(item, (tuple, list)):
        for elem in item:
            _assert_clean_model_tree(elem, ancestors)
    elif isinstance(item, dict):
        for val in item.values():
            _assert_clean_model_tree(val, ancestors)


def _expected_candidate_assumptions(
    *,
    origin: Literal["MEMBER", "DEPENDENCY"],
    category: str,
    has_direct_unclassified: bool,
    has_direct_counterevidence: bool,
    has_redacted_or_unavailable: bool,
    topology_available: bool,
    has_partial_provider_coverage: bool,
    truncated: bool,
) -> tuple[str, ...]:
    """Compute exact sorted unique unresolved_assumptions tuple per A1-R2 D55-10."""
    assumptions: list[str] = []
    if origin == "DEPENDENCY":
        assumptions.append(_T_NONMEMBER)
    if category == CauseCategory.UNKNOWN_CAUSE.value:
        if (
            not has_direct_unclassified
            and not has_direct_counterevidence
            and not has_redacted_or_unavailable
        ):
            assumptions.append(_T_TOPOLOGY_ONLY)
        if has_direct_unclassified:
            assumptions.append(_T_UNCLASSIFIED)
        if not has_direct_unclassified and has_direct_counterevidence:
            assumptions.append(_T_COUNTER_ONLY)
    if has_redacted_or_unavailable:
        assumptions.append(_T_REDACTED)
    if not topology_available:
        assumptions.append(_T_TOPO_STALE)
    if has_partial_provider_coverage:
        assumptions.append(_T_PARTIAL_PROVIDER)
    if truncated:
        assumptions.append(_T_TRUNCATED)
    return tuple(sorted(set(assumptions)))


def _candidate_error(
    message: str, *, code: FailureCode = FailureCode.INVALID_HANDOFF
) -> RCACandidateGenerationError:
    return RCACandidateGenerationError(
        message,
        failure=RCAFailure(stage="CANDIDATES", code=code, recoverable=False),
    )


def _candidate_limit_error(message: str) -> RCACandidateLimitError:
    return RCACandidateLimitError(
        message,
        failure=RCAFailure(
            stage="CANDIDATES", code=FailureCode.LIMIT_EXCEEDED, recoverable=False
        ),
    )


class ExclusionReasonCount(Contract):
    """Immutable per-reason count of inspected exclusions (omits zero counts)."""

    reason: CandidateExclusionReason
    count: Annotated[int, Field(strict=True, ge=1)]


class IncludedCandidateEntry(Contract):
    """Immutable disposition ledger record for one emitted CandidateCause."""

    candidate_id: CanonicalUUID
    service_id: CanonicalUUID
    service_name: Identifier
    category: CauseCategory
    origin: Literal["MEMBER", "DEPENDENCY"]
    min_hop_depth: Annotated[int, Field(strict=True, ge=0, le=MAX_APPROVED_HOPS)]
    supporting_evidence_count: Annotated[
        int, Field(strict=True, ge=0, le=MAX_APPROVED_EVIDENCE_ITEMS)
    ]
    contradictory_evidence_count: Annotated[
        int, Field(strict=True, ge=0, le=MAX_APPROVED_EVIDENCE_ITEMS)
    ]
    retained_path_count: Annotated[
        int, Field(strict=True, ge=0, le=MAX_APPROVED_TOPOLOGY_PATHS)
    ]
    paths_truncated: bool

    @model_validator(mode="after")
    def _validate_entry(self) -> IncludedCandidateEntry:
        expected_id = derive_candidate_id(self.service_id, self.category.value)
        if self.candidate_id != expected_id:
            raise ValueError("IncludedCandidateEntry candidate_id mismatch")
        if self.origin == "MEMBER":
            if self.min_hop_depth != 0:
                raise ValueError("MEMBER candidate must have min_hop_depth == 0")
        else:
            if self.min_hop_depth < 1:
                raise ValueError("DEPENDENCY candidate must have min_hop_depth >= 1")
            if self.retained_path_count < 1:
                raise ValueError(
                    "DEPENDENCY candidate requires retained_path_count >= 1"
                )
        if self.category == CauseCategory.UNKNOWN_CAUSE:
            if (
                self.supporting_evidence_count != 0
                or self.contradictory_evidence_count != 0
            ):
                raise ValueError(
                    "unknown_cause candidate must have zero supporting and contradictory evidence"
                )
        elif self.supporting_evidence_count < 1:
            raise ValueError(
                "Specific cause candidate requires supporting_evidence_count >= 1"
            )
        if (
            self.supporting_evidence_count + self.contradictory_evidence_count
            > MAX_APPROVED_EVIDENCE_ITEMS
        ):
            raise ValueError(
                "Candidate supporting + contradictory evidence exceeds approved ceiling"
            )
        return self


class ExcludedDispositionEntry(Contract):
    """Immutable bounded disposition ledger record for an excluded service or candidate."""

    priority: Annotated[int, Field(strict=True, ge=1, le=5)]
    service_id: CanonicalUUID
    service_name: Identifier | None
    category: CauseCategory | None
    reason: CandidateExclusionReason

    @model_validator(mode="after")
    def _validate_entry(self) -> ExcludedDispositionEntry:
        is_absent = self.reason == CandidateExclusionReason.SERVICE_ABSENT_FROM_TOPOLOGY
        if (self.service_name is None) != is_absent:
            raise ValueError(
                "service_name must be None iff reason == SERVICE_ABSENT_FROM_TOPOLOGY"
            )
        is_candidate_level = self.reason in _CANDIDATE_LEVEL_EXCLUSION_REASONS
        if (self.category is not None) != is_candidate_level:
            raise ValueError(
                "category must be non-None iff reason in {CANDIDATE_CAP_EXCEEDED, PATH_CAP_EXCEEDED}"
            )
        if self.reason not in _ALLOWED_REASONS_BY_PRIORITY[self.priority]:
            raise ValueError(
                f"Exclusion reason {self.reason.value} is not valid at priority P{self.priority}"
            )
        return self


class CandidateDispositionLedger(Contract):
    """Bounded immutable disposition ledger separating generation completeness from verdict."""

    included: Annotated[
        tuple[IncludedCandidateEntry, ...],
        Field(max_length=MAX_DISPOSITION_INCLUDED_ENTRIES),
    ]
    excluded: Annotated[
        tuple[ExcludedDispositionEntry, ...],
        Field(max_length=MAX_DISPOSITION_EXCLUDED_ENTRIES),
    ]
    excluded_counts_by_reason: Annotated[
        tuple[ExclusionReasonCount, ...],
        Field(max_length=len(CandidateExclusionReason)),
    ]
    excluded_entries_truncated: bool
    excluded_entries_omitted_count: Annotated[int, Field(strict=True, ge=0)]
    retained_reachable_service_count: Annotated[
        int, Field(strict=True, ge=0, le=MAX_APPROVED_CANDIDATES)
    ]
    topology_available: bool
    traversal_complete: bool
    path_enumeration_complete: bool
    candidate_enumeration_complete: bool
    ledger_complete: bool
    unexplored_frontier_present: bool

    @field_validator("included")
    @classmethod
    def _validate_included_order(
        cls, value: tuple[IncludedCandidateEntry, ...]
    ) -> tuple[IncludedCandidateEntry, ...]:
        return _require_strictly_ordered_unique(
            value,
            lambda e: (str(e.service_id), e.category.value),
            field_name="ledger.included",
        )

    @field_validator("excluded")
    @classmethod
    def _validate_excluded_order(
        cls, value: tuple[ExcludedDispositionEntry, ...]
    ) -> tuple[ExcludedDispositionEntry, ...]:
        return _require_strictly_ordered_unique(
            value,
            lambda e: (
                e.priority,
                str(e.service_id),
                e.category.value if e.category is not None else "",
                e.reason.value,
            ),
            field_name="ledger.excluded",
        )

    @field_validator("excluded_counts_by_reason")
    @classmethod
    def _validate_counts_order(
        cls, value: tuple[ExclusionReasonCount, ...]
    ) -> tuple[ExclusionReasonCount, ...]:
        return _require_strictly_ordered_unique(
            value,
            lambda c: c.reason.value,
            field_name="ledger.excluded_counts_by_reason",
        )

    @model_validator(mode="after")
    def _validate_ledger(self) -> CandidateDispositionLedger:
        # 1. Included unique identities, consistent service metadata, and Tier 1/2 separation.
        included_ids = {e.candidate_id for e in self.included}
        if len(included_ids) != len(self.included):
            raise ValueError("Duplicate candidate_id in ledger.included")

        included_pairs = {(e.service_id, e.category) for e in self.included}
        included_service_meta: dict[Any, tuple[str, str, int]] = {}
        has_specific = False
        has_unknown = False
        for entry in self.included:
            meta = (entry.service_name, entry.origin, entry.min_hop_depth)
            existing = included_service_meta.get(entry.service_id)
            if existing is not None and existing != meta:
                raise ValueError(
                    "Inconsistent service_name/origin/min_hop_depth for same service_id in ledger.included"
                )
            included_service_meta[entry.service_id] = meta
            if entry.category == CauseCategory.UNKNOWN_CAUSE:
                has_unknown = True
            else:
                has_specific = True

        if has_specific and has_unknown:
            raise ValueError(
                "ledger.included cannot mix unknown_cause with specific cause candidates"
            )

        # 2. Excluded deduplication, service-name consistency, and disjointness from included.
        service_names: dict[Any, str | None] = {
            sid: meta[0] for sid, meta in included_service_meta.items()
        }
        service_level_excluded_ids: set[Any] = set()
        candidate_level_excluded_services: set[Any] = set()
        candidate_level_excluded_pairs: set[tuple[Any, CauseCategory]] = set()
        p3_service_ids: set[Any] = set()

        for excl in self.excluded:
            if excl.service_id in service_names:
                if service_names[excl.service_id] != excl.service_name:
                    raise ValueError(
                        "Inconsistent service_name across ledger entries for same service_id"
                    )
            else:
                service_names[excl.service_id] = excl.service_name

            if excl.priority == 3:
                p3_service_ids.add(excl.service_id)

            if excl.category is None:
                if excl.service_id in service_level_excluded_ids:
                    raise ValueError(
                        "Duplicate service-level ExcludedDispositionEntry for same service_id"
                    )
                if excl.service_id in included_service_meta:
                    raise ValueError(
                        "Service in ledger.included cannot also carry a service-level exclusion"
                    )
                if excl.service_id in candidate_level_excluded_services:
                    raise ValueError(
                        "Service cannot carry both service-level and candidate-level exclusions"
                    )
                service_level_excluded_ids.add(excl.service_id)
            else:
                if excl.service_id in service_level_excluded_ids:
                    raise ValueError(
                        "Service cannot carry both service-level and candidate-level exclusions"
                    )
                pair = (excl.service_id, excl.category)
                if pair in included_pairs:
                    raise ValueError(
                        "Candidate cannot appear in both ledger.included and ledger.excluded"
                    )
                if pair in candidate_level_excluded_pairs:
                    raise ValueError(
                        "Duplicate candidate-level ExcludedDispositionEntry for same (service_id, category)"
                    )
                if (
                    excl.reason == CandidateExclusionReason.CANDIDATE_CAP_EXCEEDED
                    and excl.category == CauseCategory.UNKNOWN_CAUSE
                ):
                    raise ValueError(
                        "CANDIDATE_CAP_EXCEEDED cannot apply to unknown_cause"
                    )
                if excl.category == CauseCategory.UNKNOWN_CAUSE:
                    has_unknown = True
                else:
                    has_specific = True
                candidate_level_excluded_pairs.add(pair)
                candidate_level_excluded_services.add(excl.service_id)

        if has_specific and has_unknown:
            raise ValueError(
                "ledger cannot mix unknown_cause with specific cause candidates across included and excluded"
            )

        # 3. Exclusion count and omitted-entry invariants.
        counts_map = {c.reason: c.count for c in self.excluded_counts_by_reason}
        actual_counts = Counter(e.reason for e in self.excluded)
        for reason, observed_count in actual_counts.items():
            if reason not in counts_map or observed_count > counts_map[reason]:
                raise ValueError(
                    "ledger.excluded counts exceed excluded_counts_by_reason"
                )

        total_counted = sum(counts_map.values())
        expected_omitted = total_counted - len(self.excluded)
        if (
            expected_omitted < 0
            or self.excluded_entries_omitted_count != expected_omitted
        ):
            raise ValueError(
                "excluded_entries_omitted_count must equal sum(excluded_counts_by_reason) - len(excluded)"
            )
        if self.excluded_entries_truncated != (self.excluded_entries_omitted_count > 0):
            raise ValueError(
                "excluded_entries_truncated mirror mismatch with excluded_entries_omitted_count"
            )
        if (
            self.excluded_entries_truncated
            and len(self.excluded) != MAX_DISPOSITION_EXCLUDED_ENTRIES
        ):
            raise ValueError(
                "excluded_entries_truncated requires ledger.excluded to reach its 128-entry ceiling"
            )
        if not self.excluded_entries_truncated and dict(actual_counts) != counts_map:
            raise ValueError(
                "When excluded_entries_truncated is False, excluded_counts_by_reason must match ledger.excluded exactly"
            )

        # 4. Retained reachable service accounting.
        retained_services_observed = set(included_service_meta) | p3_service_ids
        if len(retained_services_observed) > self.retained_reachable_service_count:
            raise ValueError(
                "Observed retained reachable services exceed retained_reachable_service_count"
            )
        if (
            not self.excluded_entries_truncated
            and len(retained_services_observed) != self.retained_reachable_service_count
        ):
            raise ValueError(
                "When excluded_entries_truncated is False, retained_reachable_service_count must equal accounted retained services"
            )

        # 5. Tier-2 vs deferred-unclassified consistency.
        if (
            CandidateExclusionReason.UNCLASSIFIED_ONLY_DEFERRED_TO_SPECIFIC_CAUSES
            in counts_map
        ):
            if has_unknown:
                raise ValueError(
                    "UNCLASSIFIED_ONLY_DEFERRED_TO_SPECIFIC_CAUSES cannot occur when unknown_cause is emitted"
                )
            has_specific_evidence = has_specific or (
                self.excluded_entries_truncated
                and (
                    CandidateExclusionReason.CANDIDATE_CAP_EXCEEDED in counts_map
                    or CandidateExclusionReason.PATH_CAP_EXCEEDED in counts_map
                )
            )
            if not has_specific_evidence:
                raise ValueError(
                    "UNCLASSIFIED_ONLY_DEFERRED_TO_SPECIFIC_CAUSES requires at least one specific cause candidate"
                )

        # 6. Halted-frontier & completeness flag consistency (D55-09).
        if not self.traversal_complete:
            if self.path_enumeration_complete or self.candidate_enumeration_complete:
                raise ValueError(
                    "Incomplete traversal requires path_enumeration_complete=False and candidate_enumeration_complete=False"
                )
            if any(e.priority == 5 for e in self.excluded):
                raise ValueError(
                    "P5 unvisited-node exclusions are forbidden when traversal_complete is False"
                )
            if (
                CandidateExclusionReason.NOT_REACHABLE_DOWNSTREAM_WITHIN_HOPS
                in counts_map
            ):
                raise ValueError(
                    "NOT_REACHABLE_DOWNSTREAM_WITHIN_HOPS is forbidden when traversal_complete is False"
                )
        elif CandidateExclusionReason.REACHABLE_SERVICE_CAP_EXCEEDED in counts_map:
            raise ValueError(
                "REACHABLE_SERVICE_CAP_EXCEEDED requires traversal_complete=False"
            )

        if CandidateExclusionReason.CANDIDATE_CAP_EXCEEDED in counts_map:
            if self.candidate_enumeration_complete:
                raise ValueError(
                    "CANDIDATE_CAP_EXCEEDED requires candidate_enumeration_complete=False"
                )

        if CandidateExclusionReason.PATH_CAP_EXCEEDED in counts_map:
            if self.candidate_enumeration_complete or self.path_enumeration_complete:
                raise ValueError(
                    "PATH_CAP_EXCEEDED requires candidate_enumeration_complete=False and path_enumeration_complete=False"
                )

        expected_unexplored = (
            not self.traversal_complete or not self.path_enumeration_complete
        )
        if self.unexplored_frontier_present != expected_unexplored:
            raise ValueError("unexplored_frontier_present completeness mismatch")

        expected_ledger_complete = (
            self.traversal_complete
            and self.path_enumeration_complete
            and self.candidate_enumeration_complete
            and not self.excluded_entries_truncated
        )
        if self.ledger_complete != expected_ledger_complete:
            raise ValueError("ledger_complete completeness mismatch")

        return self


class CandidateGenerationResult(Contract):
    """Immutable bounded candidate-generation envelope bound to admitted, context, and policy pins."""

    schema_version: Literal["rca-candidate-generation/1.0"] = (
        SUPPORTED_CANDIDATE_GENERATION_SCHEMA_VERSION
    )
    source_context_fingerprint: Fingerprint
    admitted_context_fingerprint: Fingerprint
    policy_fingerprint: Fingerprint
    topology_available: bool
    candidates: Annotated[
        tuple[CandidateCause, ...], Field(max_length=MAX_APPROVED_CANDIDATES)
    ]
    ledger: CandidateDispositionLedger
    truncated: bool
    truncation_reasons: Annotated[
        tuple[CandidateTruncationReason, ...],
        Field(max_length=len(CandidateTruncationReason)),
    ]
    total_retained_paths: Annotated[
        int, Field(strict=True, ge=0, le=MAX_APPROVED_TOPOLOGY_PATHS)
    ]
    generation_fingerprint: Fingerprint

    @field_validator("candidates")
    @classmethod
    def _validate_candidates_order(
        cls, value: tuple[CandidateCause, ...]
    ) -> tuple[CandidateCause, ...]:
        return _require_strictly_ordered_unique(
            value,
            lambda c: (str(c.service_id), c.category),
            field_name="candidates",
        )

    @field_validator("truncation_reasons")
    @classmethod
    def _validate_truncation_reasons_order(
        cls, value: tuple[CandidateTruncationReason, ...]
    ) -> tuple[CandidateTruncationReason, ...]:
        return _require_strictly_ordered_unique(
            value,
            lambda r: r.value,
            field_name="truncation_reasons",
        )

    @model_validator(mode="after")
    def _validate_result(self) -> CandidateGenerationResult:
        # 1. Topology availability & truncation flag mirrors.
        if self.topology_available != self.ledger.topology_available:
            raise ValueError("topology_available must mirror ledger.topology_available")
        if self.truncated != bool(self.truncation_reasons):
            raise ValueError("truncated must equal bool(truncation_reasons)")

        reason_set = set(self.truncation_reasons)
        counts_map = {c.reason: c.count for c in self.ledger.excluded_counts_by_reason}

        # 2. Exact completeness formulas (A1-R2 D55-09).
        expected_traversal_complete = not bool(
            reason_set & _TRAVERSAL_TRUNCATION_REASONS
        )
        if self.ledger.traversal_complete != expected_traversal_complete:
            raise ValueError(
                "ledger.traversal_complete disagrees with truncation_reasons"
            )
        expected_path_complete = expected_traversal_complete and not bool(
            reason_set & _PATH_TRUNCATION_REASONS
        )
        if self.ledger.path_enumeration_complete != expected_path_complete:
            raise ValueError(
                "ledger.path_enumeration_complete disagrees with truncation_reasons"
            )
        expected_candidate_complete = (
            expected_traversal_complete
            and CandidateTruncationReason.CANDIDATE_CAP not in reason_set
            and CandidateExclusionReason.PATH_CAP_EXCEEDED not in counts_map
        )
        if self.ledger.candidate_enumeration_complete != expected_candidate_complete:
            raise ValueError(
                "ledger.candidate_enumeration_complete disagrees with truncation_reasons and PATH_CAP_EXCEEDED"
            )

        # 3. Cross-consistency between truncation_reasons and exclusion counts.
        if (CandidateTruncationReason.CANDIDATE_CAP in reason_set) != (
            CandidateExclusionReason.CANDIDATE_CAP_EXCEEDED in counts_map
        ):
            raise ValueError(
                "CANDIDATE_CAP truncation reason requires CANDIDATE_CAP_EXCEEDED exclusion count"
            )
        if (
            CandidateExclusionReason.PATH_CAP_EXCEEDED in counts_map
            and CandidateTruncationReason.GLOBAL_PATH_CAP not in reason_set
        ):
            raise ValueError(
                "PATH_CAP_EXCEEDED exclusion count requires GLOBAL_PATH_CAP truncation reason"
            )
        if (
            CandidateTruncationReason.REACHABLE_SERVICE_CAP in reason_set
            and CandidateExclusionReason.REACHABLE_SERVICE_CAP_EXCEEDED
            not in counts_map
        ):
            raise ValueError(
                "REACHABLE_SERVICE_CAP truncation reason requires REACHABLE_SERVICE_CAP_EXCEEDED exclusion count"
            )

        # 4. Candidate identities, categories, paths, assumptions, and ledger.included mirror.
        if len(self.candidates) != len(self.ledger.included):
            raise ValueError("candidates and ledger.included cardinality mismatch")

        candidate_ids = {c.candidate_id for c in self.candidates}
        if len(candidate_ids) != len(self.candidates):
            raise ValueError("Duplicate candidate_id in candidates")

        graph_path_capped = (
            CandidateTruncationReason.GRAPH_PATH_ENUMERATION_CAP in reason_set
        )
        global_path_capped = CandidateTruncationReason.GLOBAL_PATH_CAP in reason_set
        any_paths_truncated = False
        total_paths = 0
        partial_provider_flags: set[bool] = set()

        for cand, entry in zip(self.candidates, self.ledger.included, strict=True):
            if cand.category not in _CAUSE_CATEGORY_VALUES:
                raise ValueError(
                    f"Unsupported candidate cause category: {cand.category}"
                )
            if (
                cand.candidate_id != entry.candidate_id
                or cand.service_id != entry.service_id
                or cand.category != entry.category.value
                or cand.origin != entry.origin
            ):
                raise ValueError("Candidate does not match ledger.included entry")
            if (
                len(cand.supporting_evidence) != entry.supporting_evidence_count
                or len(cand.contradictory_evidence)
                != entry.contradictory_evidence_count
                or len(cand.topology_paths) != entry.retained_path_count
            ):
                raise ValueError("Candidate counts disagree with ledger.included entry")

            for assumption in cand.unresolved_assumptions:
                validate_safe_rca_text(assumption)
                if assumption not in _ALLOWED_ASSUMPTION_TEXTS:
                    raise ValueError(
                        "unresolved_assumptions entry outside closed 8-template registry"
                    )

            assump_set = set(cand.unresolved_assumptions)
            if (_T_NONMEMBER in assump_set) != (cand.origin == "DEPENDENCY"):
                raise ValueError("ASSUMP_NONMEMBER_DEPENDENCY predicate mismatch")
            if (_T_TOPO_STALE in assump_set) != (not self.topology_available):
                raise ValueError("ASSUMP_TOPOLOGY_STALE predicate mismatch")
            if (_T_TRUNCATED in assump_set) != self.truncated:
                raise ValueError("ASSUMP_TRUNCATED_UNIVERSE predicate mismatch")
            partial_provider_flags.add(_T_PARTIAL_PROVIDER in assump_set)
            if cand.category != CauseCategory.UNKNOWN_CAUSE.value:
                if assump_set & _UNKNOWN_ONLY_ASSUMPTION_TEXTS:
                    raise ValueError(
                        "Specific cause candidate cannot carry unknown_cause-only assumption"
                    )
            else:
                has_topo_only = _T_TOPOLOGY_ONLY in assump_set
                has_unclass = _T_UNCLASSIFIED in assump_set
                has_counter = _T_COUNTER_ONLY in assump_set
                has_redacted = _T_REDACTED in assump_set
                if has_topo_only and (has_unclass or has_counter or has_redacted):
                    raise ValueError(
                        "ASSUMP_TOPOLOGY_ONLY cannot co-occur with unclassified, counterevidence, or redacted assumptions"
                    )
                if has_counter and has_unclass:
                    raise ValueError(
                        "ASSUMP_COUNTEREVIDENCE_ONLY cannot co-occur with ASSUMP_UNCLASSIFIED_SYMPTOMS"
                    )
                if not (has_topo_only or has_unclass or has_counter or has_redacted):
                    raise ValueError(
                        "unknown_cause candidate requires a valid fallback assumption template"
                    )

            for path in cand.topology_paths:
                if path.direction != "DOWNSTREAM":
                    raise ValueError(
                        "CandidateGenerationResult paths must use DOWNSTREAM direction"
                    )
                if path.nodes[-1] != cand.service_id:
                    raise ValueError(
                        "Candidate path terminal node must equal candidate.service_id"
                    )
                if cand.origin == "DEPENDENCY" and len(path.edge_types) < 1:
                    raise ValueError(
                        "DEPENDENCY candidate path must have at least 1 edge"
                    )

            if cand.topology_paths:
                shortest_retained = min(len(p.edge_types) for p in cand.topology_paths)
                if shortest_retained != entry.min_hop_depth:
                    raise ValueError(
                        "Shortest retained path depth disagrees with ledger.included min_hop_depth"
                    )
            else:
                if not global_path_capped or not entry.paths_truncated:
                    raise ValueError(
                        "Empty topology_paths on MEMBER candidate requires GLOBAL_PATH_CAP and paths_truncated=True"
                    )

            if graph_path_capped and not entry.paths_truncated:
                raise ValueError(
                    "GRAPH_PATH_ENUMERATION_CAP requires paths_truncated=True on all included entries"
                )
            if entry.paths_truncated and not (graph_path_capped or global_path_capped):
                raise ValueError(
                    "paths_truncated=True requires GRAPH_PATH_ENUMERATION_CAP or GLOBAL_PATH_CAP"
                )
            if entry.paths_truncated:
                any_paths_truncated = True

            total_paths += len(cand.topology_paths)

        if total_paths > MAX_APPROVED_TOPOLOGY_PATHS:
            raise ValueError("Global retained topology path ceiling exceeded")
        if self.total_retained_paths != total_paths:
            raise ValueError(
                "total_retained_paths must equal sum(len(c.topology_paths) for c in candidates)"
            )
        if (
            global_path_capped
            and not any_paths_truncated
            and CandidateExclusionReason.PATH_CAP_EXCEEDED not in counts_map
        ):
            raise ValueError(
                "GLOBAL_PATH_CAP requires at least one truncated candidate path or PATH_CAP_EXCEEDED exclusion"
            )

        if len(partial_provider_flags) > 1:
            raise ValueError(
                "ASSUMP_PARTIAL_PROVIDER_COVERAGE must be uniform across all candidates"
            )

        # 5. Generation fingerprint verification.
        if self.generation_fingerprint != _compute_generation_fingerprint_unchecked(
            self
        ):
            raise ValueError("Candidate generation_fingerprint mismatch")

        return self


def _compute_generation_fingerprint_unchecked(
    result: CandidateGenerationResult,
) -> str:
    payload = result.model_dump(mode="json")
    projection = {k: v for k, v in payload.items() if k != "generation_fingerprint"}
    return hashlib.sha256(
        _canonical_bytes(projection, MAX_CANDIDATE_GENERATION_BYTES)
    ).hexdigest()


def compute_candidate_generation_fingerprint(
    result: CandidateGenerationResult,
) -> str:
    """Compute canonical lowercase 64-hex SHA-256 over CandidateGenerationResult excluding itself."""
    if type(result) is not CandidateGenerationResult:
        raise _candidate_error("CandidateGenerationResult instance required")
    try:
        _assert_clean_model_tree(result)
        return _compute_generation_fingerprint_unchecked(result)
    except BlastRadiusLimitError as exc:
        raise _candidate_limit_error(
            "Candidate generation result exceeds 4 MiB ceiling"
        ) from exc
    except Exception as exc:
        raise _candidate_error(
            "Failed to compute candidate generation fingerprint"
        ) from exc


def build_candidate_generation_result(
    *,
    source_context_fingerprint: str,
    admitted_context_fingerprint: str,
    policy_fingerprint: str,
    topology_available: bool,
    candidates: tuple[CandidateCause, ...],
    ledger: CandidateDispositionLedger,
    truncated: bool,
    truncation_reasons: tuple[CandidateTruncationReason, ...],
    total_retained_paths: int,
) -> CandidateGenerationResult:
    """Construct and validate a signed CandidateGenerationResult without performing generation."""
    try:
        provisional = CandidateGenerationResult.model_construct(
            schema_version=SUPPORTED_CANDIDATE_GENERATION_SCHEMA_VERSION,
            source_context_fingerprint=source_context_fingerprint,
            admitted_context_fingerprint=admitted_context_fingerprint,
            policy_fingerprint=policy_fingerprint,
            topology_available=topology_available,
            candidates=candidates,
            ledger=ledger,
            truncated=truncated,
            truncation_reasons=truncation_reasons,
            total_retained_paths=total_retained_paths,
            generation_fingerprint="0" * 64,
        )
        fingerprint = _compute_generation_fingerprint_unchecked(provisional)
        result = CandidateGenerationResult(
            schema_version=SUPPORTED_CANDIDATE_GENERATION_SCHEMA_VERSION,
            source_context_fingerprint=source_context_fingerprint,
            admitted_context_fingerprint=admitted_context_fingerprint,
            policy_fingerprint=policy_fingerprint,
            topology_available=topology_available,
            candidates=candidates,
            ledger=ledger,
            truncated=truncated,
            truncation_reasons=truncation_reasons,
            total_retained_paths=total_retained_paths,
            generation_fingerprint=fingerprint,
        )
        _canonical_bytes(result.model_dump(mode="json"), MAX_CANDIDATE_GENERATION_BYTES)
        return result
    except RCACandidateLimitError:
        raise
    except RCACandidateGenerationError:
        raise
    except BlastRadiusLimitError as exc:
        raise _candidate_limit_error(
            "Candidate generation result exceeds 4 MiB ceiling"
        ) from exc
    except Exception as exc:
        if _has_cause(exc, (BlastRadiusLimitError, RCALimitError)):
            raise _candidate_limit_error(
                "Candidate generation result exceeds 4 MiB ceiling"
            ) from exc
        raise _candidate_error("Invalid candidate generation result") from exc


def serialize_candidate_generation_result(result: CandidateGenerationResult) -> bytes:
    """Revalidate all Python types and emit canonical UTF-8 JSON bytes bounded at 4 MiB."""
    try:
        if type(result) is not CandidateGenerationResult:
            raise ValueError("CandidateGenerationResult instance required")
        # Check byte ceiling before full model revalidation so ValidationError never masks LIMIT_EXCEEDED.
        _canonical_bytes(result.model_dump(mode="json"), MAX_CANDIDATE_GENERATION_BYTES)
        fresh = _fresh(result, CandidateGenerationResult)
        return _canonical_bytes(
            fresh.model_dump(mode="json"), MAX_CANDIDATE_GENERATION_BYTES
        )
    except RCACandidateLimitError:
        raise
    except BlastRadiusLimitError as exc:
        raise _candidate_limit_error(
            "Candidate generation result exceeds 4 MiB ceiling"
        ) from exc
    except Exception as exc:
        if _has_cause(exc, (BlastRadiusLimitError, RCALimitError)):
            raise _candidate_limit_error(
                "Candidate generation result exceeds 4 MiB ceiling"
            ) from exc
        raise _candidate_error("Invalid candidate generation result") from exc


def deserialize_candidate_generation_result(raw: bytes) -> CandidateGenerationResult:
    """Decode and strictly validate canonical CandidateGenerationResult wire bytes."""
    try:
        if type(raw) is not bytes:  # noqa: E721
            raise ValueError("Candidate generation wire payload must be bytes")
        payload = _decode_object(raw, MAX_CANDIDATE_GENERATION_BYTES)
        model = CandidateGenerationResult.model_validate_json(
            _canonical_bytes(payload, MAX_CANDIDATE_GENERATION_BYTES)
        )
        serialize_candidate_generation_result(model)
        return model
    except RCACandidateLimitError:
        raise
    except BlastRadiusLimitError as exc:
        raise _candidate_limit_error(
            "Candidate generation wire payload exceeds 4 MiB ceiling"
        ) from exc
    except Exception as exc:
        if _has_cause(exc, (BlastRadiusLimitError, RCALimitError)):
            raise _candidate_limit_error(
                "Candidate generation wire payload exceeds 4 MiB ceiling"
            ) from exc
        raise _candidate_error("Invalid candidate generation wire payload") from exc


def validate_candidate_generation_binding(
    *,
    result: CandidateGenerationResult,
    admitted: AdmittedGraphContext,
    context: RCAContextSnapshot,
) -> CandidateGenerationResult:
    """Bind and authenticate a CandidateGenerationResult against admitted graph, context, and policy.

    Verifies exact fingerprints, policy bounds, topology identities/edges/directions,
    evidence references/compatibility, exclusion consistency, and upstream truncation
    mirrors without performing traversal or candidate generation.
    """
    try:
        if type(result) is not CandidateGenerationResult:
            raise _candidate_error("CandidateGenerationResult instance required")
        if type(admitted) is not AdmittedGraphContext:
            raise _candidate_error("AdmittedGraphContext instance required")
        if type(context) is not RCAContextSnapshot:
            raise _candidate_error("RCAContextSnapshot instance required")

        # Check byte ceiling before full model revalidation so Pydantic never masks LIMIT_EXCEEDED.
        _canonical_bytes(result.model_dump(mode="json"), MAX_CANDIDATE_GENERATION_BYTES)
        fresh_result = _fresh(result, CandidateGenerationResult)
        fresh_admitted = _fresh(admitted, AdmittedGraphContext)
        fresh_context = _fresh(context, RCAContextSnapshot)
    except RCACandidateLimitError:
        raise
    except RCACandidateGenerationError:
        raise
    except BlastRadiusLimitError as exc:
        raise _candidate_limit_error(
            "Candidate generation result exceeds 4 MiB ceiling"
        ) from exc
    except Exception as exc:
        if _has_cause(exc, (BlastRadiusLimitError, RCALimitError)):
            raise _candidate_limit_error(
                "Candidate generation binding payload exceeds byte ceiling"
            ) from exc
        raise _candidate_error("Invalid candidate generation binding input") from exc

    policy = fresh_admitted.policy

    # 1. Authenticate admitted graph <-> context & policy symptom-rule bindings (D55-01).
    if fresh_context.source != fresh_admitted.rca_input.source:
        raise _candidate_error("Context source differs from admitted graph source pins")
    enabled_providers = {p.provider.value for p in policy.providers if p.enabled}
    coverages = {p.provider: p for p in fresh_context.providers}
    if set(coverages) != enabled_providers:
        raise _candidate_error(
            "Context providers do not match enabled policy providers"
        )
    if coverages[RCAProviderId.TOPOLOGY.value] != fresh_admitted.topology_coverage:
        raise _candidate_error(
            "Context topology coverage differs from admitted graph coverage",
            code=FailureCode.TOPOLOGY_MISMATCH,
        )
    if len(fresh_context.evidence) > policy.limits.max_evidence_items:
        raise _candidate_limit_error(
            "Context evidence exceeds policy.limits.max_evidence_items"
        )
    try:
        _canonical_bytes(
            fresh_context.model_dump(mode="json"), policy.limits.max_context_bytes
        )
    except BlastRadiusLimitError as exc:
        raise _candidate_limit_error(
            "Context exceeds policy.limits.max_context_bytes"
        ) from exc
    if (
        policy.traversal.candidate_direction != "DOWNSTREAM"
        or policy.traversal.impact_direction != "UPSTREAM"
        or policy.traversal.max_nodes_per_path != policy.traversal.max_hops + 1
    ):
        raise _candidate_error(
            "Admitted traversal policy violates approved DOWNSTREAM/UPSTREAM invariants"
        )

    symptom_rules = {r.category.value: r for r in policy.symptom_rules}
    window = fresh_admitted.evidence_window
    for item in fresh_context.evidence:
        if item.provider == RCAProviderId.TOPOLOGY.value:
            raise _candidate_error("EvidenceItem cannot use provider='topology'")
        rule = symptom_rules.get(item.category)
        if rule is None:
            raise _candidate_error(
                f"EvidenceItem category {item.category!r} is outside policy.symptom_rules"
            )
        if item.provider != rule.provider.value or item.source != rule.source:
            raise _candidate_error(
                f"EvidenceItem provider/source violates symptom rule for {item.category!r}"
            )
        if item.observed_value is not None and item.unit != rule.unit:
            raise _candidate_error(
                f"EvidenceItem unit disagrees with symptom rule for {item.category!r}"
            )
        if not (
            window.window_start
            <= item.start_at
            <= item.end_at
            <= window.effective_window_end
        ):
            raise _candidate_error(
                "EvidenceItem timestamps fall outside admitted evidence window"
            )

    # 2. Authenticate fingerprint & topology-availability bindings.
    expected_context_fp = compute_context_fingerprint(fresh_context)
    expected_admitted_fp = compute_admitted_context_fingerprint(fresh_admitted)
    expected_policy_fp = compute_policy_fingerprint(policy)

    if fresh_result.source_context_fingerprint != expected_context_fp:
        raise _candidate_error(
            "Result source_context_fingerprint disagrees with RCAContextSnapshot"
        )
    if fresh_result.admitted_context_fingerprint != expected_admitted_fp:
        raise _candidate_error(
            "Result admitted_context_fingerprint disagrees with AdmittedGraphContext"
        )
    if fresh_result.policy_fingerprint != expected_policy_fp:
        raise _candidate_error(
            "Result policy_fingerprint disagrees with admitted RCAPolicyConfig"
        )
    if fresh_result.topology_available != fresh_admitted.topology_coverage.available:
        raise _candidate_error(
            "Result topology_available disagrees with admitted topology_coverage.available",
            code=FailureCode.TOPOLOGY_MISMATCH,
        )

    # 3. Enforce selected policy numeric limits.
    if len(fresh_result.candidates) > policy.limits.max_candidates:
        raise _candidate_limit_error(
            "Result candidates exceed policy.limits.max_candidates"
        )
    if (
        fresh_result.ledger.retained_reachable_service_count
        > policy.limits.max_candidates
    ):
        raise _candidate_limit_error(
            "Result retained_reachable_service_count exceeds policy.limits.max_candidates"
        )
    if fresh_result.total_retained_paths > policy.limits.max_topology_paths:
        raise _candidate_limit_error(
            "Result total_retained_paths exceeds policy.limits.max_topology_paths"
        )

    # 4. Authenticate topology identities, origins, paths, and policy hop limits.
    by_id = {m.service_id: m for m in fresh_admitted.service_name_to_id}
    excluded_types = set(policy.traversal.exclude_service_types)
    member_ids = set(fresh_admitted.rca_input.source.member_service_ids)
    non_excluded_member_ids = {
        sid for sid in member_ids if by_id[sid].service_type.value not in excluded_types
    }
    downstream_edges = {
        (e.upstream_service_id, e.downstream_service_id, e.dependency_type)
        for e in fresh_admitted.topology_snapshot.edges
    }
    evidence_by_id = {e.evidence_id: e for e in fresh_context.evidence}
    evidence_service_ids = {e.service_id for e in fresh_context.evidence}
    evidence_by_service: dict[Any, list[Any]] = {}
    for ev_item in fresh_context.evidence:
        evidence_by_service.setdefault(ev_item.service_id, []).append(ev_item)
    p1_excluded_member_ids = {
        excl.service_id for excl in fresh_result.ledger.excluded if excl.priority == 1
    }
    has_partial_provider_coverage = any(
        p.provider != RCAProviderId.TOPOLOGY.value and not p.available
        for p in fresh_context.providers
    )
    counterevidence_categories = frozenset(
        r.category.value
        for r in policy.symptom_rules
        if r.role == SymptomRole.COUNTEREVIDENCE
    )
    compat_by_category = {
        entry.cause_category.value: (
            frozenset(s.value for s in entry.compatible_symptoms),
            frozenset(s.value for s in entry.contradictory_symptoms),
        )
        for entry in policy.compatibility_map
    }

    for cand, entry in zip(
        fresh_result.candidates, fresh_result.ledger.included, strict=True
    ):
        mapping = by_id.get(cand.service_id)
        if mapping is None:
            raise _candidate_error(
                "Candidate service_id is absent from admitted topology snapshot",
                code=FailureCode.TOPOLOGY_MISMATCH,
            )
        if mapping.service_name != entry.service_name:
            raise _candidate_error(
                "IncludedCandidateEntry service_name disagrees with admitted topology bijection",
                code=FailureCode.TOPOLOGY_MISMATCH,
            )
        if mapping.service_type.value in excluded_types:
            raise _candidate_error(
                "Candidate service_type is excluded by policy.traversal.exclude_service_types",
                code=FailureCode.TOPOLOGY_MISMATCH,
            )
        expected_origin = (
            "MEMBER" if cand.service_id in non_excluded_member_ids else "DEPENDENCY"
        )
        if cand.origin != expected_origin:
            raise _candidate_error(
                "Candidate origin disagrees with admitted incident member_service_ids",
                code=FailureCode.TOPOLOGY_MISMATCH,
            )
        if entry.min_hop_depth > policy.traversal.max_hops:
            raise _candidate_limit_error(
                "IncludedCandidateEntry min_hop_depth exceeds policy.traversal.max_hops"
            )

        for path in cand.topology_paths:
            if (
                len(path.edge_types) > policy.traversal.max_hops
                or len(path.nodes) > policy.traversal.max_nodes_per_path
            ):
                raise _candidate_limit_error(
                    "Candidate topology path exceeds policy traversal hop/node limits"
                )
            if (
                path.nodes[0] not in non_excluded_member_ids
                or path.nodes[0] in p1_excluded_member_ids
            ):
                raise _candidate_error(
                    "Candidate path origin node must be a retained non-excluded incident member",
                    code=FailureCode.TOPOLOGY_MISMATCH,
                )
            for node_id in path.nodes:
                node_meta = by_id.get(node_id)
                if node_meta is None:
                    raise _candidate_error(
                        "Candidate path node absent from admitted topology snapshot",
                        code=FailureCode.TOPOLOGY_MISMATCH,
                    )
                if (
                    node_meta.service_type.value in excluded_types
                    or node_id in p1_excluded_member_ids
                ):
                    raise _candidate_error(
                        "Candidate path traverses excluded service",
                        code=FailureCode.TOPOLOGY_MISMATCH,
                    )
            for idx, dep_type in enumerate(path.edge_types):
                step = (path.nodes[idx], path.nodes[idx + 1], dep_type)
                if step not in downstream_edges:
                    raise _candidate_error(
                        "Candidate path edge does not exist as DOWNSTREAM edge in admitted topology",
                        code=FailureCode.TOPOLOGY_MISMATCH,
                    )

        service_items = evidence_by_service.get(cand.service_id, [])
        direct_service_items = [
            ev
            for ev in service_items
            if ev.source != "TOPOLOGY"
            and ev.observed_value is not None
            and not ev.redacted
        ]
        has_direct_unclassified = any(
            ev.category in _UNCLASSIFIED_CATEGORIES for ev in direct_service_items
        )
        has_direct_counterevidence = any(
            ev.category in counterevidence_categories for ev in direct_service_items
        )
        has_redacted_or_unavailable = any(
            ev.observed_value is None for ev in service_items
        )

        if (
            cand.category == CauseCategory.UNKNOWN_CAUSE.value
            and cand.origin == "DEPENDENCY"
            and not has_direct_unclassified
        ):
            raise _candidate_error(
                "Nonmember DEPENDENCY unknown_cause requires a directly observed unclassified symptom"
            )

        expected_assumptions = _expected_candidate_assumptions(
            origin=cand.origin,
            category=cand.category,
            has_direct_unclassified=has_direct_unclassified,
            has_direct_counterevidence=has_direct_counterevidence,
            has_redacted_or_unavailable=has_redacted_or_unavailable,
            topology_available=fresh_admitted.topology_coverage.available,
            has_partial_provider_coverage=has_partial_provider_coverage,
            truncated=fresh_result.truncated,
        )
        if cand.unresolved_assumptions != expected_assumptions:
            raise _candidate_error(
                "Candidate unresolved_assumptions disagree with normative D55-10 predicates"
            )

        compatible_symptoms, contradictory_symptoms = compat_by_category[cand.category]
        for eid in cand.supporting_evidence:
            ev = evidence_by_id.get(eid)
            if ev is None:
                raise _candidate_error(
                    "Candidate supporting_evidence references unknown evidence_id"
                )
            if ev.service_id != cand.service_id:
                raise _candidate_error(
                    "Candidate supporting_evidence references evidence from a different service"
                )
            if ev.source == "TOPOLOGY" or ev.observed_value is None or ev.redacted:
                raise _candidate_error(
                    "Candidate supporting_evidence must reference directly observed non-redacted evidence"
                )
            if ev.category not in compatible_symptoms:
                raise _candidate_error(
                    "Candidate supporting_evidence category is incompatible with candidate cause"
                )

        for eid in cand.contradictory_evidence:
            ev = evidence_by_id.get(eid)
            if ev is None:
                raise _candidate_error(
                    "Candidate contradictory_evidence references unknown evidence_id"
                )
            if ev.service_id != cand.service_id:
                raise _candidate_error(
                    "Candidate contradictory_evidence references evidence from a different service"
                )
            if ev.source == "TOPOLOGY" or ev.observed_value is None or ev.redacted:
                raise _candidate_error(
                    "Candidate contradictory_evidence must reference directly observed non-redacted evidence"
                )
            if ev.category not in contradictory_symptoms:
                raise _candidate_error(
                    "Candidate contradictory_evidence category is not contradictory for candidate cause"
                )

        if cand.category != CauseCategory.UNKNOWN_CAUSE.value:
            expected_supporting = tuple(
                sorted(
                    (
                        ev.evidence_id
                        for ev in direct_service_items
                        if ev.category in compatible_symptoms
                    ),
                    key=str,
                )
            )
            expected_contradictory = tuple(
                sorted(
                    (
                        ev.evidence_id
                        for ev in direct_service_items
                        if ev.category in contradictory_symptoms
                    ),
                    key=str,
                )
            )
            if cand.supporting_evidence != expected_supporting:
                raise _candidate_error(
                    "Candidate supporting_evidence omits directly observed compatible evidence"
                )
            if cand.contradictory_evidence != expected_contradictory:
                raise _candidate_error(
                    "Candidate contradictory_evidence omits directly observed contradictory evidence"
                )

    # 5. Authenticate excluded disposition records against admitted topology & evidence.
    for excl in fresh_result.ledger.excluded:
        if excl.reason == CandidateExclusionReason.SERVICE_ABSENT_FROM_TOPOLOGY:
            if excl.service_id in by_id:
                raise _candidate_error(
                    "SERVICE_ABSENT_FROM_TOPOLOGY entry references a service present in topology",
                    code=FailureCode.TOPOLOGY_MISMATCH,
                )
            if excl.service_id not in evidence_service_ids:
                raise _candidate_error(
                    "SERVICE_ABSENT_FROM_TOPOLOGY entry must be referenced by context.evidence"
                )
            continue

        excl_meta = by_id.get(excl.service_id)
        if excl_meta is None:
            raise _candidate_error(
                "Excluded disposition entry references service_id absent from topology",
                code=FailureCode.TOPOLOGY_MISMATCH,
            )
        if excl_meta.service_name != excl.service_name:
            raise _candidate_error(
                "Excluded disposition entry service_name disagrees with admitted topology bijection",
                code=FailureCode.TOPOLOGY_MISMATCH,
            )
        is_excluded_type = excl_meta.service_type.value in excluded_types
        if (
            excl.reason == CandidateExclusionReason.EXCLUDED_SERVICE_TYPE
        ) != is_excluded_type:
            raise _candidate_error(
                "EXCLUDED_SERVICE_TYPE reason disagrees with admitted node service_type",
                code=FailureCode.TOPOLOGY_MISMATCH,
            )
        if excl.priority == 1 and excl.service_id not in member_ids:
            raise _candidate_error(
                "P1 excluded entry must reference an incident member service",
                code=FailureCode.TOPOLOGY_MISMATCH,
            )
        if excl.service_id in member_ids and excl.priority in (2, 4, 5):
            raise _candidate_error(
                "Excluded incident member must use priority P1 (or P3 if retained reachable)",
                code=FailureCode.TOPOLOGY_MISMATCH,
            )
        if excl.priority == 2 and excl.service_id not in evidence_service_ids:
            raise _candidate_error(
                "P2 excluded entry must reference a service observed in context.evidence"
            )
        if (
            excl.service_id not in member_ids
            and excl.service_id in evidence_service_ids
            and excl.priority in (4, 5)
        ):
            raise _candidate_error(
                "Excluded non-member service observed in context.evidence must use priority P2 (or P3 if retained reachable)"
            )
        if (
            excl.reason == CandidateExclusionReason.PATH_CAP_EXCEEDED
            and excl.service_id in non_excluded_member_ids
        ):
            raise _candidate_error(
                "PATH_CAP_EXCEEDED applies only to nonmember DEPENDENCY candidates",
                code=FailureCode.TOPOLOGY_MISMATCH,
            )

    # 6. Authenticate upstream truncation mirrors (R1-M2 disjointness).
    reason_set = set(fresh_result.truncation_reasons)
    expected_p4_trunc = fresh_admitted.rca_input.source.topology_truncated
    expected_elig_trunc = fresh_admitted.eligible_services_truncated
    expected_prov_trunc = any(
        p.provider != RCAProviderId.TOPOLOGY.value and p.truncated
        for p in fresh_context.providers
    )
    if (
        CandidateTruncationReason.PHASE4_TOPOLOGY_TRUNCATED in reason_set
    ) != expected_p4_trunc:
        raise _candidate_error(
            "PHASE4_TOPOLOGY_TRUNCATED disagrees with admitted source.topology_truncated"
        )
    if (
        CandidateTruncationReason.CONTEXT_ELIGIBLE_SERVICES_TRUNCATED in reason_set
    ) != expected_elig_trunc:
        raise _candidate_error(
            "CONTEXT_ELIGIBLE_SERVICES_TRUNCATED disagrees with admitted.eligible_services_truncated"
        )
    if (
        CandidateTruncationReason.CONTEXT_PROVIDER_TRUNCATED in reason_set
    ) != expected_prov_trunc:
        raise _candidate_error(
            "CONTEXT_PROVIDER_TRUNCATED disagrees with non-topology context.providers truncation"
        )

    return fresh_result


def validate_candidate_generation_binding_from_assembly(
    *,
    result: CandidateGenerationResult,
    assembly: RCAContextAssemblyResult,
) -> CandidateGenerationResult:
    """Convenience binding validator taking an RCAContextAssemblyResult."""
    try:
        if type(assembly) is not RCAContextAssemblyResult:
            raise _candidate_error("RCAContextAssemblyResult instance required")
        fresh_assembly = _fresh(assembly, RCAContextAssemblyResult)
    except RCACandidateLimitError:
        raise
    except RCACandidateGenerationError:
        raise
    except Exception as exc:
        if _has_cause(exc, (BlastRadiusLimitError, RCALimitError)):
            raise _candidate_limit_error(
                "RCAContextAssemblyResult exceeds byte ceiling"
            ) from exc
        raise _candidate_error("Invalid RCAContextAssemblyResult") from exc

    return validate_candidate_generation_binding(
        result=result,
        admitted=fresh_assembly.admitted,
        context=fresh_assembly.context,
    )


@dataclass(frozen=True)
class _EligibleCandidateDraft:
    service_id: UUID
    category: CauseCategory
    origin: Literal["MEMBER", "DEPENDENCY"]
    min_hop_depth: int
    supporting_evidence: tuple[UUID, ...]
    contradictory_evidence: tuple[UUID, ...]


def _path_canonical_key(
    path: RCAPath,
) -> tuple[tuple[str, ...], tuple[str, ...], str]:
    return (
        tuple(map(str, path.nodes)),
        tuple(e.value for e in path.edge_types),
        path.direction,
    )


def _path_retention_key(
    path: RCAPath,
) -> tuple[int, tuple[str, ...], tuple[str, ...], str]:
    return (
        len(path.edge_types),
        tuple(map(str, path.nodes)),
        tuple(e.value for e in path.edge_types),
        path.direction,
    )


def _authenticate_generation_inputs(
    *,
    admitted: AdmittedGraphContext,
    context: RCAContextSnapshot,
) -> tuple[AdmittedGraphContext, RCAContextSnapshot]:
    """Revalidate and cross-authenticate (AdmittedGraphContext, RCAContextSnapshot) (D55-01)."""
    try:
        if type(admitted) is not AdmittedGraphContext:
            raise _candidate_error("AdmittedGraphContext instance required")
        if type(context) is not RCAContextSnapshot:
            raise _candidate_error("RCAContextSnapshot instance required")
        fresh_admitted = _fresh(admitted, AdmittedGraphContext)
        fresh_context = _fresh(context, RCAContextSnapshot)
    except RCACandidateLimitError:
        raise
    except RCACandidateGenerationError:
        raise
    except BlastRadiusLimitError as exc:
        raise _candidate_limit_error(
            "Candidate generation input exceeds byte ceiling"
        ) from exc
    except Exception as exc:
        if _has_cause(exc, (BlastRadiusLimitError, RCALimitError)):
            raise _candidate_limit_error(
                "Candidate generation input exceeds byte ceiling"
            ) from exc
        raise _candidate_error("Invalid candidate generation input") from exc

    policy = fresh_admitted.policy
    if fresh_context.source != fresh_admitted.rca_input.source:
        raise _candidate_error("Context source differs from admitted graph source pins")

    enabled_providers = {p.provider.value for p in policy.providers if p.enabled}
    coverages = {p.provider: p for p in fresh_context.providers}
    if set(coverages) != enabled_providers:
        raise _candidate_error(
            "Context providers do not match enabled policy providers"
        )
    if coverages[RCAProviderId.TOPOLOGY.value] != fresh_admitted.topology_coverage:
        raise _candidate_error(
            "Context topology coverage differs from admitted graph coverage",
            code=FailureCode.TOPOLOGY_MISMATCH,
        )
    if len(fresh_context.evidence) > policy.limits.max_evidence_items:
        raise _candidate_limit_error(
            "Context evidence exceeds policy.limits.max_evidence_items"
        )
    try:
        _canonical_bytes(
            fresh_context.model_dump(mode="json"), policy.limits.max_context_bytes
        )
    except BlastRadiusLimitError as exc:
        raise _candidate_limit_error(
            "Context exceeds policy.limits.max_context_bytes"
        ) from exc

    # Direction-inversion guard (D55-02 / RCA-QUAL-08).
    if (
        policy.traversal.candidate_direction != "DOWNSTREAM"
        or policy.traversal.impact_direction != "UPSTREAM"
        or policy.traversal.max_nodes_per_path != policy.traversal.max_hops + 1
    ):
        raise _candidate_error(
            "Admitted traversal policy violates approved DOWNSTREAM/UPSTREAM invariants"
        )

    symptom_rules = {r.category.value: r for r in policy.symptom_rules}
    window = fresh_admitted.evidence_window
    for item in fresh_context.evidence:
        if item.provider == RCAProviderId.TOPOLOGY.value:
            raise _candidate_error("EvidenceItem cannot use provider='topology'")
        rule = symptom_rules.get(item.category)
        if rule is None:
            raise _candidate_error(
                f"EvidenceItem category {item.category!r} is outside policy.symptom_rules"
            )
        if item.provider != rule.provider.value or item.source != rule.source:
            raise _candidate_error(
                f"EvidenceItem provider/source violates symptom rule for {item.category!r}"
            )
        if item.observed_value is not None and item.unit != rule.unit:
            raise _candidate_error(
                f"EvidenceItem unit disagrees with symptom rule for {item.category!r}"
            )
        if not (
            window.window_start
            <= item.start_at
            <= item.end_at
            <= window.effective_window_end
        ):
            raise _candidate_error(
                "EvidenceItem timestamps fall outside admitted evidence window"
            )

    return fresh_admitted, fresh_context


def generate_candidates(
    *,
    admitted: AdmittedGraphContext,
    context: RCAContextSnapshot,
) -> CandidateGenerationResult:
    """Pure synchronous deterministic bounded RCA candidate-cause generator (Task 5.5-T1).

    Implements A1-R2 decisions D55-01 through D55-11:
    - Level-synchronized bounded DOWNSTREAM BFS excluding policy.traversal.exclude_service_types
    - Bounded per-hop acyclic simple DOWNSTREAM path enumeration with witness preservation
    - Specific-cause compatibility eligibility and anti-margin-stealing two-tier unknown_cause
    - Structural-proximity candidate cap and two-pass global path allocation
    - 5-tier priority bounded disposition ledger (<= 128 excluded) with halted-frontier honesty
    - Exact 8-template unresolved_assumptions predicates and canonical generation_fingerprint
    """
    fresh_admitted, fresh_context = _authenticate_generation_inputs(
        admitted=admitted, context=context
    )
    policy = fresh_admitted.policy
    max_candidates = policy.limits.max_candidates
    max_hops = policy.traversal.max_hops
    max_topology_paths = policy.limits.max_topology_paths
    excluded_types = frozenset(policy.traversal.exclude_service_types)

    # 1. Read-only graph structures exclusively from admitted topology snapshot.
    by_id = {m.service_id: m for m in fresh_admitted.service_name_to_id}
    outgoing_sets: dict[UUID, set[tuple[UUID, DependencyType]]] = {}
    for edge in fresh_admitted.topology_snapshot.edges:
        outgoing_sets.setdefault(edge.upstream_service_id, set()).add(
            (edge.downstream_service_id, edge.dependency_type)
        )
    outgoing: dict[UUID, tuple[tuple[UUID, DependencyType], ...]] = {
        uid: tuple(sorted(targets, key=lambda t: (str(t[0]), t[1].value)))
        for uid, targets in outgoing_sets.items()
    }

    # Upstream truncation mirrors (R1-M2 disjointness).
    truncation_reasons: set[CandidateTruncationReason] = set()
    if fresh_admitted.rca_input.source.topology_truncated:
        truncation_reasons.add(CandidateTruncationReason.PHASE4_TOPOLOGY_TRUNCATED)
    if fresh_admitted.eligible_services_truncated:
        truncation_reasons.add(
            CandidateTruncationReason.CONTEXT_ELIGIBLE_SERVICES_TRUNCATED
        )
    if any(
        p.provider != RCAProviderId.TOPOLOGY.value and p.truncated
        for p in fresh_context.providers
    ):
        truncation_reasons.add(CandidateTruncationReason.CONTEXT_PROVIDER_TRUNCATED)

    # 2. Level-synchronized bounded DOWNSTREAM BFS (D55-02, D55-07 (1), R1-B1).
    member_ids_sorted = sorted(
        fresh_admitted.rca_input.source.member_service_ids, key=str
    )
    excluded_type_members: list[UUID] = []
    non_excluded_members: list[UUID] = []
    for sid in member_ids_sorted:
        if by_id[sid].service_type.value in excluded_types:
            excluded_type_members.append(sid)
        else:
            non_excluded_members.append(sid)

    retained_depth: dict[UUID, int] = {}
    retained_origin: dict[UUID, Literal["MEMBER", "DEPENDENCY"]] = {}
    witness_path: dict[UUID, RCAPath] = {}
    p1_overflow_members: list[UUID] = []
    p4_external_neighbors: set[UUID] = set()
    p4_frontier_overflow: set[UUID] = set()

    if len(non_excluded_members) > max_candidates:
        admitted_members = non_excluded_members[:max_candidates]
        p1_overflow_members = non_excluded_members[max_candidates:]
        truncation_reasons.add(CandidateTruncationReason.REACHABLE_SERVICE_CAP)
        for m in admitted_members:
            retained_depth[m] = 0
            retained_origin[m] = "MEMBER"
            witness_path[m] = RCAPath(nodes=(m,), edge_types=(), direction="DOWNSTREAM")
    else:
        for m in non_excluded_members:
            retained_depth[m] = 0
            retained_origin[m] = "MEMBER"
            witness_path[m] = RCAPath(nodes=(m,), edge_types=(), direction="DOWNSTREAM")

        frontier: list[UUID] = list(non_excluded_members)
        for depth in range(max_hops):
            if not frontier:
                break
            next_witness: dict[UUID, tuple[UUID, DependencyType]] = {}
            for u in frontier:
                for v, dep_type in outgoing.get(u, ()):
                    if by_id[v].service_type.value in excluded_types:
                        p4_external_neighbors.add(v)
                        continue
                    if v in retained_depth:
                        continue
                    if v not in next_witness:
                        next_witness[v] = (u, dep_type)

            if not next_witness:
                break

            next_ids = sorted(next_witness.keys(), key=str)
            remaining = max_candidates - len(retained_depth)
            if len(next_ids) <= remaining:
                for v in next_ids:
                    parent_id, dep_type = next_witness[v]
                    parent_path = witness_path[parent_id]
                    retained_depth[v] = depth + 1
                    retained_origin[v] = "DEPENDENCY"
                    witness_path[v] = RCAPath(
                        nodes=parent_path.nodes + (v,),
                        edge_types=parent_path.edge_types + (dep_type,),
                        direction="DOWNSTREAM",
                    )
                frontier = next_ids
            else:
                for v in next_ids[:remaining]:
                    parent_id, dep_type = next_witness[v]
                    parent_path = witness_path[parent_id]
                    retained_depth[v] = depth + 1
                    retained_origin[v] = "DEPENDENCY"
                    witness_path[v] = RCAPath(
                        nodes=parent_path.nodes + (v,),
                        edge_types=parent_path.edge_types + (dep_type,),
                        direction="DOWNSTREAM",
                    )
                p4_frontier_overflow.update(next_ids[remaining:])
                truncation_reasons.add(CandidateTruncationReason.REACHABLE_SERVICE_CAP)
                break

    retained_services = set(retained_depth.keys())

    # 3. Bounded per-hop acyclic simple DOWNSTREAM path enumeration (D55-06, D55-07 (2)).
    paths_by_target: dict[
        UUID, dict[tuple[tuple[str, ...], tuple[str, ...], str], RCAPath]
    ] = {sid: {} for sid in retained_services}
    retained_members_sorted = sorted(
        (sid for sid in retained_services if retained_origin[sid] == "MEMBER"),
        key=str,
    )
    frontier_paths: list[RCAPath] = []
    for m in retained_members_sorted:
        p0 = witness_path[m]
        paths_by_target[m][_path_canonical_key(p0)] = p0
        frontier_paths.append(p0)

    nontrivial_path_count = 0
    path_enum_capped = False
    for _hop in range(1, max_hops + 1):
        if not frontier_paths or path_enum_capped:
            break
        next_frontier: list[RCAPath] = []
        for path in frontier_paths:
            tail = path.nodes[-1]
            visited_nodes = set(path.nodes)
            for v, dep_type in outgoing.get(tail, ()):
                if v not in retained_services or v in visited_nodes:
                    continue
                nontrivial_path_count += 1
                if nontrivial_path_count > max_topology_paths:
                    path_enum_capped = True
                    truncation_reasons.add(
                        CandidateTruncationReason.GRAPH_PATH_ENUMERATION_CAP
                    )
                    break
                new_path = RCAPath(
                    nodes=path.nodes + (v,),
                    edge_types=path.edge_types + (dep_type,),
                    direction="DOWNSTREAM",
                )
                paths_by_target[v][_path_canonical_key(new_path)] = new_path
                next_frontier.append(new_path)
            if path_enum_capped:
                break
        if not path_enum_capped:
            frontier_paths = sorted(next_frontier, key=_path_canonical_key)

    # Preserve every retained DEPENDENCY service's Step-(1) canonical shortest BFS witness path.
    for sid in retained_services:
        if retained_origin[sid] == "DEPENDENCY":
            wp = witness_path[sid]
            paths_by_target[sid].setdefault(_path_canonical_key(wp), wp)

    # 4. Evidence indexing & two-tier candidate eligibility (D55-03, D55-04, D55-05).
    all_ev_by_service: dict[UUID, list[EvidenceItem]] = {}
    direct_ev_by_service: dict[UUID, list[EvidenceItem]] = {}
    for ev in fresh_context.evidence:
        all_ev_by_service.setdefault(ev.service_id, []).append(ev)
        if (
            ev.source != "TOPOLOGY"
            and ev.observed_value is not None
            and not ev.redacted
        ):
            direct_ev_by_service.setdefault(ev.service_id, []).append(ev)

    counterevidence_categories = frozenset(
        r.category.value
        for r in policy.symptom_rules
        if r.role == SymptomRole.COUNTEREVIDENCE
    )
    specific_compat = tuple(
        (
            entry.cause_category,
            frozenset(s.value for s in entry.compatible_symptoms),
            frozenset(s.value for s in entry.contradictory_symptoms),
        )
        for entry in policy.compatibility_map
        if entry.cause_category != CauseCategory.UNKNOWN_CAUSE
    )

    eligible_drafts: list[_EligibleCandidateDraft] = []
    # Tier 1: specific compatible causes across retained reachable services.
    for sid in sorted(retained_services, key=str):
        direct_items = direct_ev_by_service.get(sid, [])
        if not direct_items:
            continue
        for cause_cat, compat_syms, contra_syms in specific_compat:
            sup = tuple(
                sorted(
                    (
                        ev.evidence_id
                        for ev in direct_items
                        if ev.category in compat_syms
                    ),
                    key=str,
                )
            )
            if not sup:
                continue
            ctr = tuple(
                sorted(
                    (
                        ev.evidence_id
                        for ev in direct_items
                        if ev.category in contra_syms
                    ),
                    key=str,
                )
            )
            eligible_drafts.append(
                _EligibleCandidateDraft(
                    service_id=sid,
                    category=cause_cat,
                    origin=retained_origin[sid],
                    min_hop_depth=retained_depth[sid],
                    supporting_evidence=sup,
                    contradictory_evidence=ctr,
                )
            )

    # Tier 2: unknown_cause ONLY when zero specific causes exist across retained_services.
    if not eligible_drafts:
        unclassified_services = [
            sid
            for sid in sorted(retained_services, key=str)
            if any(
                ev.category in _UNCLASSIFIED_CATEGORIES
                for ev in direct_ev_by_service.get(sid, [])
            )
        ]
        if unclassified_services:
            # Tier 2a: retained eligible services with directly observed unclassified symptoms.
            for sid in unclassified_services:
                eligible_drafts.append(
                    _EligibleCandidateDraft(
                        service_id=sid,
                        category=CauseCategory.UNKNOWN_CAUSE,
                        origin=retained_origin[sid],
                        min_hop_depth=retained_depth[sid],
                        supporting_evidence=(),
                        contradictory_evidence=(),
                    )
                )
        else:
            # Tier 2b: retained non-excluded MEMBER services only.
            for m in retained_members_sorted:
                eligible_drafts.append(
                    _EligibleCandidateDraft(
                        service_id=m,
                        category=CauseCategory.UNKNOWN_CAUSE,
                        origin="MEMBER",
                        min_hop_depth=0,
                        supporting_evidence=(),
                        contradictory_evidence=(),
                    )
                )

    # 5. Candidate cap trimming in structural proximity priority order (D55-07 (3), D55-08).
    eligible_drafts.sort(
        key=lambda d: (
            0 if d.origin == "MEMBER" else 1,
            d.min_hop_depth,
            str(d.service_id),
            d.category.value,
        )
    )
    if len(eligible_drafts) > max_candidates:
        retained_drafts = eligible_drafts[:max_candidates]
        dropped_by_cand_cap = eligible_drafts[max_candidates:]
        truncation_reasons.add(CandidateTruncationReason.CANDIDATE_CAP)
    else:
        retained_drafts = eligible_drafts
        dropped_by_cand_cap = []

    # 6. Two-pass global path allocation enforcing sum(paths) <= max_topology_paths (D55-07 (4)).
    pools: dict[tuple[UUID, CauseCategory], list[RCAPath]] = {}
    for draft in retained_drafts:
        key = (draft.service_id, draft.category)
        pools[key] = sorted(
            paths_by_target[draft.service_id].values(), key=_path_retention_key
        )

    remaining_path_budget = max_topology_paths
    allocated_paths: dict[tuple[UUID, CauseCategory], list[RCAPath]] = {}
    surviving_drafts: list[_EligibleCandidateDraft] = []
    dropped_by_path_cap: list[_EligibleCandidateDraft] = []
    global_path_capped = False

    # Pass 1: reserve 1 shortest path per candidate in retention priority order.
    for draft in retained_drafts:
        key = (draft.service_id, draft.category)
        pool = pools[key]
        if remaining_path_budget > 0 and pool:
            allocated_paths[key] = [pool[0]]
            remaining_path_budget -= 1
            surviving_drafts.append(draft)
        else:
            global_path_capped = True
            if draft.origin == "DEPENDENCY":
                dropped_by_path_cap.append(draft)
            else:
                allocated_paths[key] = []
                surviving_drafts.append(draft)

    # Pass 2: round-robin allocate remaining shortest paths until budget or pools exhaust.
    next_pool_idx: dict[tuple[UUID, CauseCategory], int] = {
        (d.service_id, d.category): len(allocated_paths[(d.service_id, d.category)])
        for d in surviving_drafts
    }
    while remaining_path_budget > 0:
        allocated_any = False
        for draft in surviving_drafts:
            if remaining_path_budget == 0:
                break
            key = (draft.service_id, draft.category)
            idx = next_pool_idx[key]
            if idx < len(pools[key]):
                allocated_paths[key].append(pools[key][idx])
                next_pool_idx[key] = idx + 1
                remaining_path_budget -= 1
                allocated_any = True
        if not allocated_any:
            break

    for draft in surviving_drafts:
        key = (draft.service_id, draft.category)
        if len(allocated_paths[key]) < len(pools[key]):
            global_path_capped = True

    if global_path_capped:
        truncation_reasons.add(CandidateTruncationReason.GLOBAL_PATH_CAP)

    # 7. Final canonical candidates & included ledger entries (D55-08, D55-10, R1-M1).
    sorted_truncation_reasons = tuple(sorted(truncation_reasons, key=lambda r: r.value))
    truncated = bool(sorted_truncation_reasons)
    topology_available = fresh_admitted.topology_coverage.available
    has_partial_provider_coverage = any(
        p.provider != RCAProviderId.TOPOLOGY.value and not p.available
        for p in fresh_context.providers
    )
    graph_path_enum_capped = (
        CandidateTruncationReason.GRAPH_PATH_ENUMERATION_CAP in truncation_reasons
    )

    surviving_drafts.sort(key=lambda d: (str(d.service_id), d.category.value))
    candidates_list: list[CandidateCause] = []
    included_list: list[IncludedCandidateEntry] = []
    total_retained_paths = 0

    for draft in surviving_drafts:
        key = (draft.service_id, draft.category)
        service_items = all_ev_by_service.get(draft.service_id, [])
        direct_items = direct_ev_by_service.get(draft.service_id, [])
        assumptions = _expected_candidate_assumptions(
            origin=draft.origin,
            category=draft.category.value,
            has_direct_unclassified=any(
                ev.category in _UNCLASSIFIED_CATEGORIES for ev in direct_items
            ),
            has_direct_counterevidence=any(
                ev.category in counterevidence_categories for ev in direct_items
            ),
            has_redacted_or_unavailable=any(
                ev.observed_value is None for ev in service_items
            ),
            topology_available=topology_available,
            has_partial_provider_coverage=has_partial_provider_coverage,
            truncated=truncated,
        )
        retained_paths = tuple(sorted(allocated_paths[key], key=_path_canonical_key))
        cand_id = derive_candidate_id(draft.service_id, draft.category.value)
        paths_truncated = (
            len(retained_paths) < len(pools[key])
        ) or graph_path_enum_capped
        total_retained_paths += len(retained_paths)

        candidates_list.append(
            CandidateCause(
                candidate_id=cand_id,
                service_id=draft.service_id,
                category=draft.category.value,
                origin=draft.origin,
                supporting_evidence=draft.supporting_evidence,
                contradictory_evidence=draft.contradictory_evidence,
                unresolved_assumptions=assumptions,
                topology_paths=retained_paths,
            )
        )
        included_list.append(
            IncludedCandidateEntry(
                candidate_id=cand_id,
                service_id=draft.service_id,
                service_name=by_id[draft.service_id].service_name,
                category=draft.category,
                origin=draft.origin,
                min_hop_depth=draft.min_hop_depth,
                supporting_evidence_count=len(draft.supporting_evidence),
                contradictory_evidence_count=len(draft.contradictory_evidence),
                retained_path_count=len(retained_paths),
                paths_truncated=paths_truncated,
            )
        )

    # 8. 5-tier priority bounded disposition ledger & halted-frontier honesty (D55-09, R1-B1).
    traversal_complete = not bool(truncation_reasons & _TRAVERSAL_TRUNCATION_REASONS)
    service_level_best: dict[
        UUID, tuple[int, str | None, CandidateExclusionReason]
    ] = {}

    def _record_service_exclusion(
        priority: int,
        sid: UUID,
        name: str | None,
        reason: CandidateExclusionReason,
    ) -> None:
        existing = service_level_best.get(sid)
        if existing is None or priority < existing[0]:
            service_level_best[sid] = (priority, name, reason)

    # P1: Excluded MEMBER services (EXTERNAL or >max_candidates member overflow).
    for sid in excluded_type_members:
        _record_service_exclusion(
            1,
            sid,
            by_id[sid].service_name,
            CandidateExclusionReason.EXCLUDED_SERVICE_TYPE,
        )
    for sid in p1_overflow_members:
        _record_service_exclusion(
            1,
            sid,
            by_id[sid].service_name,
            CandidateExclusionReason.REACHABLE_SERVICE_CAP_EXCEEDED,
        )

    # P2: Excluded services referenced in context.evidence.
    for sid in sorted(all_ev_by_service.keys(), key=str):
        if sid in retained_services:
            continue
        if sid not in by_id:
            _record_service_exclusion(
                2, sid, None, CandidateExclusionReason.SERVICE_ABSENT_FROM_TOPOLOGY
            )
        elif by_id[sid].service_type.value in excluded_types:
            _record_service_exclusion(
                2,
                sid,
                by_id[sid].service_name,
                CandidateExclusionReason.EXCLUDED_SERVICE_TYPE,
            )
        elif traversal_complete:
            _record_service_exclusion(
                2,
                sid,
                by_id[sid].service_name,
                CandidateExclusionReason.NOT_REACHABLE_DOWNSTREAM_WITHIN_HOPS,
            )
        else:
            _record_service_exclusion(
                2,
                sid,
                by_id[sid].service_name,
                CandidateExclusionReason.REACHABLE_SERVICE_CAP_EXCEEDED,
            )

    # P3: Candidate-level exclusions and non-candidate retained reachable services.
    candidate_level_exclusions: list[ExcludedDispositionEntry] = []
    for draft in dropped_by_cand_cap:
        candidate_level_exclusions.append(
            ExcludedDispositionEntry(
                priority=3,
                service_id=draft.service_id,
                service_name=by_id[draft.service_id].service_name,
                category=draft.category,
                reason=CandidateExclusionReason.CANDIDATE_CAP_EXCEEDED,
            )
        )
    for draft in dropped_by_path_cap:
        candidate_level_exclusions.append(
            ExcludedDispositionEntry(
                priority=3,
                service_id=draft.service_id,
                service_name=by_id[draft.service_id].service_name,
                category=draft.category,
                reason=CandidateExclusionReason.PATH_CAP_EXCEEDED,
            )
        )

    services_with_candidates = (
        {d.service_id for d in surviving_drafts}
        | {d.service_id for d in dropped_by_cand_cap}
        | {d.service_id for d in dropped_by_path_cap}
    )
    for sid in sorted(retained_services - services_with_candidates, key=str):
        service_items = all_ev_by_service.get(sid, [])
        direct_items = direct_ev_by_service.get(sid, [])
        if any(ev.category in _UNCLASSIFIED_CATEGORIES for ev in direct_items):
            non_cand_reason = (
                CandidateExclusionReason.UNCLASSIFIED_ONLY_DEFERRED_TO_SPECIFIC_CAUSES
            )
        elif any(ev.category in counterevidence_categories for ev in direct_items):
            non_cand_reason = CandidateExclusionReason.COUNTEREVIDENCE_ONLY
        elif any(ev.observed_value is None for ev in service_items):
            non_cand_reason = CandidateExclusionReason.REDACTED_OR_UNAVAILABLE_ONLY
        else:
            non_cand_reason = CandidateExclusionReason.NO_COMPATIBLE_SYMPTOM_OBSERVED
        _record_service_exclusion(3, sid, by_id[sid].service_name, non_cand_reason)

    # P4: Directly encountered EXTERNAL neighbors and halting-level frontier overflow.
    for sid in sorted(p4_external_neighbors, key=str):
        _record_service_exclusion(
            4,
            sid,
            by_id[sid].service_name,
            CandidateExclusionReason.EXCLUDED_SERVICE_TYPE,
        )
    for sid in sorted(p4_frontier_overflow, key=str):
        _record_service_exclusion(
            4,
            sid,
            by_id[sid].service_name,
            CandidateExclusionReason.REACHABLE_SERVICE_CAP_EXCEEDED,
        )

    # P5: Remaining unvisited topology nodes ONLY when traversal_complete == True.
    if traversal_complete:
        for sid in sorted(by_id.keys(), key=str):
            if sid in retained_services:
                continue
            if by_id[sid].service_type.value in excluded_types:
                _record_service_exclusion(
                    5,
                    sid,
                    by_id[sid].service_name,
                    CandidateExclusionReason.EXCLUDED_SERVICE_TYPE,
                )
            else:
                _record_service_exclusion(
                    5,
                    sid,
                    by_id[sid].service_name,
                    CandidateExclusionReason.NOT_REACHABLE_DOWNSTREAM_WITHIN_HOPS,
                )

    all_excluded: list[ExcludedDispositionEntry] = list(candidate_level_exclusions)
    for sid, (prio, name, reason) in service_level_best.items():
        all_excluded.append(
            ExcludedDispositionEntry(
                priority=prio,
                service_id=sid,
                service_name=name,
                category=None,
                reason=reason,
            )
        )
    all_excluded.sort(
        key=lambda e: (
            e.priority,
            str(e.service_id),
            e.category.value if e.category is not None else "",
            e.reason.value,
        )
    )

    reason_counts = Counter(e.reason for e in all_excluded)
    excluded_counts_by_reason = tuple(
        ExclusionReasonCount(reason=reason, count=count)
        for reason, count in sorted(reason_counts.items(), key=lambda kv: kv[0].value)
    )
    retained_excluded = tuple(all_excluded[:MAX_DISPOSITION_EXCLUDED_ENTRIES])
    excluded_entries_omitted_count = len(all_excluded) - len(retained_excluded)
    excluded_entries_truncated = excluded_entries_omitted_count > 0

    path_enumeration_complete = traversal_complete and not bool(
        truncation_reasons & _PATH_TRUNCATION_REASONS
    )
    candidate_enumeration_complete = (
        traversal_complete
        and CandidateTruncationReason.CANDIDATE_CAP not in truncation_reasons
        and len(dropped_by_path_cap) == 0
    )
    ledger_complete = (
        traversal_complete
        and path_enumeration_complete
        and candidate_enumeration_complete
        and not excluded_entries_truncated
    )
    unexplored_frontier_present = (
        not traversal_complete or not path_enumeration_complete
    )

    ledger = CandidateDispositionLedger(
        included=tuple(included_list),
        excluded=retained_excluded,
        excluded_counts_by_reason=excluded_counts_by_reason,
        excluded_entries_truncated=excluded_entries_truncated,
        excluded_entries_omitted_count=excluded_entries_omitted_count,
        retained_reachable_service_count=len(retained_services),
        topology_available=topology_available,
        traversal_complete=traversal_complete,
        path_enumeration_complete=path_enumeration_complete,
        candidate_enumeration_complete=candidate_enumeration_complete,
        ledger_complete=ledger_complete,
        unexplored_frontier_present=unexplored_frontier_present,
    )

    return build_candidate_generation_result(
        source_context_fingerprint=compute_context_fingerprint(fresh_context),
        admitted_context_fingerprint=compute_admitted_context_fingerprint(
            fresh_admitted
        ),
        policy_fingerprint=compute_policy_fingerprint(policy),
        topology_available=topology_available,
        candidates=tuple(candidates_list),
        ledger=ledger,
        truncated=truncated,
        truncation_reasons=sorted_truncation_reasons,
        total_retained_paths=total_retained_paths,
    )


def generate_candidates_from_assembly(
    assembly: RCAContextAssemblyResult,
) -> CandidateGenerationResult:
    """Convenience pure entry point accepting an RCAContextAssemblyResult (D55-01)."""
    try:
        if type(assembly) is not RCAContextAssemblyResult:
            raise _candidate_error("RCAContextAssemblyResult instance required")
        fresh_assembly = _fresh(assembly, RCAContextAssemblyResult)
    except RCACandidateLimitError:
        raise
    except RCACandidateGenerationError:
        raise
    except Exception as exc:
        if _has_cause(exc, (BlastRadiusLimitError, RCALimitError)):
            raise _candidate_limit_error(
                "RCAContextAssemblyResult exceeds byte ceiling"
            ) from exc
        raise _candidate_error("Invalid RCAContextAssemblyResult") from exc

    return generate_candidates(
        admitted=fresh_assembly.admitted,
        context=fresh_assembly.context,
    )
