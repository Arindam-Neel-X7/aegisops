"""Authorized short-transaction read-only RCA query and projection service.

Implements Task 5.10-RQ1 against approved Task 5.10-A1-R1 (`D510-01`..`D510-16`):
1. Internal query surface ONLY (D12): zero mounted HTTP routes, zero client
   tenant/environment/actor header trust, zero nonexistent HTTP auth claims.
2. Pre-SQL fail-closed authorization & validation gate: verifies exact
   ``ReadAuthorizationContext``, required ``ReadCapability``, callable
   ``ReadAuthorizationVerifier``, strict query contract bounds, and opaque
   cursor structure/binding BEFORE opening any database session or transaction
   (0 DB sessions, 0 queries on denial or invalid input/cursor).
3. Short read-only transactions: opens ``async with session.begin():`` and
   delegates ``SET TRANSACTION READ ONLY`` + ``SHOW transaction_read_only`` +
   ``verify_runtime_role_and_isolation`` + ``SET LOCAL app.current_tenant_id``
   to ``RCAReadRepository.enforce_read_only_transaction()``. Performs zero
   admissions, claims, context refreshes, RCA computation, or lifecycle writes.
4. Deterministic projections: projects atomic MVCC snapshots into bounded
   ``RCAAnalysisReadView``, ``RCAHistoryPage``, and ``RCAEvidencePage`` values
   after the DB transaction exits, preserving Task 5.9 selection rules,
   immutable outcomes, separate supersession metadata, and canonical byte limits.
"""

from __future__ import annotations

import asyncio
import base64
from collections.abc import Awaitable, Callable
import re
from typing import TYPE_CHECKING, Any, TypeVar
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

if TYPE_CHECKING:
    from app.rca.observability import RCAObserver
    from app.rca.observability_contracts import RCAObservationProvenance

from app.correlation.blast_radius import (
    BlastRadiusLimitError,
    _canonical_bytes,
    _decode_object,
)
from app.rca.errors import RCALimitError
from app.rca.handoff import (
    Phase6HandoffBuildContext,
    build_phase6_handoff,
)
from app.rca.models import AnalysisStatus, Phase6RCAHandoff
from app.rca.persistence_contracts import (
    PersistedAnalysisRecord,
    PersistedAnalysisResultRecord,
    PersistedIncidentTargetRecord,
    PersistedSupersessionRecord,
    TargetLifecycleState,
)
from app.rca.read_contracts import (
    MAX_CURSOR_ENCODED_BYTES,
    MAX_CURSOR_JSON_BYTES,
    AnalysisEvidencePageQuery,
    CurrentIncidentRCAQuery,
    ExactRevisionRCAQuery,
    HistoricalAnalysisQuery,
    IncidentRCAHistoryQuery,
    PendingAnalysisReason,
    Phase6HandoffExportQuery,
    Phase6HandoffIneligibleReason,
    RCAAnalysisReadView,
    RCAEvidencePage,
    RCAHistoryPage,
    RCAPhase6HandoffIneligibleError,
    RCAReadAuthorizationError,
    RCAReadCorruptionError,
    RCAReadCursorError,
    RCAReadError,
    RCAReadInputError,
    RCAReadLimitError,
    RCAReadTenantError,
    ReadAuthorizationContext,
    ReadAuthorizationVerifier,
    ReadCapability,
    ReadCursorKind,
    ReadErrorCode,
    ReadQueryCursor,
    ReadResolutionState,
    ReadSelectionMode,
    authorize_read_context,
    compute_history_cursor_binding,
    decode_and_verify_read_cursor,
    encode_read_cursor,
    project_evidence_page,
    project_history_item,
    project_persisted_analysis_to_read_view,
    serialize_read_contract,
    validate_read_query,
)
from app.rca.read_repository import (
    RCAReadRepository,
    SqlAlchemyRCAReadRepository,
    translate_rca_read_db_error,
)

_T = TypeVar("_T")
_BASE64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")

ReadRepositoryFactory = Callable[[AsyncSession, UUID, str], RCAReadRepository]


def _validate_evidence_cursor_syntax_pre_sql(cursor_str: str) -> ReadQueryCursor:
    """Validate EVIDENCE cursor syntax, size, schema, and kind pre-SQL (N510-12).

    Full SHA-256 query_binding_sha256 verification (which includes the retained
    analysis's ``result_fingerprint`` and ``incident_id``) is enforced after
    loading the committed analysis via ``project_evidence_page``.
    """
    if (
        type(cursor_str) is not str  # noqa: E721
        or not cursor_str
        or len(cursor_str.encode("utf-8", errors="replace")) > MAX_CURSOR_ENCODED_BYTES
        or _BASE64URL_RE.fullmatch(cursor_str) is None
    ):
        raise RCAReadCursorError("Malformed or oversized RCA read cursor")
    padded = cursor_str + "=" * (-len(cursor_str) % 4)
    try:
        raw_bytes = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:
        raise RCAReadCursorError("Invalid base64url RCA read cursor") from exc
    if len(raw_bytes) > MAX_CURSOR_JSON_BYTES:
        raise RCAReadCursorError("Decoded RCA read cursor exceeds byte ceiling")
    try:
        obj = _decode_object(raw_bytes, MAX_CURSOR_JSON_BYTES)
        parsed = ReadQueryCursor.model_validate_json(
            _canonical_bytes(obj, MAX_CURSOR_JSON_BYTES)
        )
    except (BlastRadiusLimitError, RCALimitError) as exc:
        raise RCAReadCursorError(
            "Decoded RCA read cursor exceeds byte ceiling"
        ) from exc
    except Exception as exc:
        raise RCAReadCursorError("Malformed RCA read cursor payload") from exc
    if parsed.kind is not ReadCursorKind.EVIDENCE:
        raise RCAReadCursorError(
            "Cursor kind does not match requested read operation",
            reason="CURSOR_KIND_MISMATCH",
        )
    return parsed


def _validate_export_target_and_supersession(
    *,
    trusted_tenant_id: UUID,
    trusted_environment: str,
    authoritative_incident_revision: int,
    registration: PersistedAnalysisRecord,
    result_record: PersistedAnalysisResultRecord,
    target: PersistedIncidentTargetRecord | None,
    supersession: PersistedSupersessionRecord | None,
) -> None:
    """Enforce tenant, incident, lifecycle, and supersession coherence before handoff export."""
    if type(registration) is not PersistedAnalysisRecord:  # noqa: E721
        raise RCAReadCorruptionError("Export snapshot registration type invalid")
    if type(result_record) is not PersistedAnalysisResultRecord:  # noqa: E721
        raise RCAReadCorruptionError("Export snapshot result type invalid")
    if (registration.identity.tenant_id, registration.identity.environment) != (
        trusted_tenant_id,
        trusted_environment,
    ):
        raise RCAReadTenantError(
            "Export analysis registration scope does not match trusted caller scope"
        )
    analysis = result_record.analysis
    if (analysis.identity.tenant_id, analysis.identity.environment) != (
        trusted_tenant_id,
        trusted_environment,
    ):
        raise RCAReadTenantError(
            "Export analysis result scope does not match trusted caller scope"
        )
    if (
        analysis.analysis_id != registration.analysis_id
        or analysis.identity != registration.identity
        or analysis.generation != registration.generation
    ):
        raise RCAReadCorruptionError(
            "Export analysis result disagrees with registered analysis identity"
        )
    if target is not None:
        if type(target) is not PersistedIncidentTargetRecord:  # noqa: E721
            raise RCAReadCorruptionError("Export snapshot target type invalid")
        if target.tenant_id != trusted_tenant_id:
            raise RCAReadTenantError(
                "Incident target tenant scope does not match trusted caller scope"
            )
        if target.incident_id != registration.identity.incident_id:
            raise RCAReadCorruptionError(
                "Incident target does not match registered analysis incident"
            )
        if (
            target.current_incident_revision is not None
            and target.current_incident_revision > authoritative_incident_revision
        ):
            raise RCAReadCorruptionError(
                "Incident target revision exceeds authoritative incident revision"
            )
        if target.current_analysis_id == registration.analysis_id:
            if (
                target.current_incident_revision
                != registration.identity.incident_revision
                or target.current_generation != registration.generation
            ):
                raise RCAReadCorruptionError(
                    "Incident target revision or generation disagrees with registered analysis"
                )
            expected_lc = (
                TargetLifecycleState.TERMINAL_FAILED
                if analysis.status is AnalysisStatus.FAILED
                else TargetLifecycleState.COMPLETED
            )
            if target.current_lifecycle_state is not expected_lc:
                raise RCAReadCorruptionError(
                    "Incident target lifecycle disagrees with committed analysis status"
                )
    if supersession is not None:
        if type(supersession) is not PersistedSupersessionRecord:  # noqa: E721
            raise RCAReadCorruptionError("Export snapshot supersession type invalid")
        if supersession.tenant_id != trusted_tenant_id:
            raise RCAReadTenantError(
                "Supersession record tenant scope does not match trusted caller scope"
            )
        if (
            supersession.incident_id != registration.identity.incident_id
            or supersession.superseded_analysis_id != registration.analysis_id
            or supersession.superseded_incident_revision
            != registration.identity.incident_revision
            or supersession.superseded_generation != registration.generation
        ):
            raise RCAReadCorruptionError(
                "Supersession record does not match registered analysis identity"
            )
        if (
            target is not None
            and target.current_analysis_id == registration.analysis_id
        ):
            raise RCAReadCorruptionError(
                "Superseded analysis cannot match incident target current_analysis_id"
            )


def _classify_read_exception(
    exc: BaseException, *, default_code: str = "READ_FAILURE"
) -> tuple[str, bool | None]:
    rec: bool | None = None
    try:
        if isinstance(exc, RCAReadError):
            raw_rec = getattr(exc, "recoverable", None)
            if type(raw_rec) is bool:  # noqa: E721
                rec = raw_rec
    except Exception:
        rec = None
    if isinstance(exc, RCAReadAuthorizationError):
        return "READ_DENIED", rec
    if isinstance(exc, RCAReadTenantError):
        return "TENANT_OR_VERSION_MISMATCH", rec
    if isinstance(exc, (RCAReadInputError, RCAReadCursorError)):
        return "INVALID_HANDOFF", rec
    if isinstance(exc, (TimeoutError, asyncio.TimeoutError)):
        return "QUERY_TIMEOUT", rec
    return default_code, rec


def _observe_projection(
    obs: RCAObserver | None,
    operation: str,
    route: str,
    provenance: RCAObservationProvenance | None,
    parent_operation_id: str | None,
    call: Callable[[], _T],
) -> _T:
    if obs is None or provenance is None:
        return call()
    with obs.operation(
        operation,
        route=route,
        provenance=provenance,
        parent_operation_id=parent_operation_id,
    ) as span:
        try:
            result = call()
        except BaseException as exc:
            try:
                code, rec = _classify_read_exception(
                    exc, default_code="PROJECTION_FAILURE"
                )
                span.classify_failure(failure_code=code, recoverable=rec)
            except Exception:
                pass
            raise
        try:
            span.set_fields(reported_failure_count=0)
        except Exception:
            pass
        return result


class RCAReadService:
    """Authorized short-transaction read-only RCA projection service."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        *,
        repository_factory: ReadRepositoryFactory = SqlAlchemyRCAReadRepository,
        observer: RCAObserver | None = None,
    ) -> None:
        if not callable(session_factory):
            raise RCAReadInputError(
                "session_factory must be a callable async_sessionmaker"
            )
        if not callable(repository_factory):
            raise RCAReadInputError("repository_factory must be callable")
        self._session_factory = session_factory
        self._repository_factory = repository_factory
        self._observer = observer

    def _resolve_observer(
        self, observer: RCAObserver | None = None
    ) -> RCAObserver | None:
        from app.rca.observability import active_observer

        return active_observer(observer if observer is not None else self._observer)

    @staticmethod
    def _authorize(
        *,
        auth_context: ReadAuthorizationContext,
        required_capability: ReadCapability,
        authorization_verifier: ReadAuthorizationVerifier,
    ) -> ReadAuthorizationContext:
        """Fail-closed pre-SQL authorization gate (D510-10)."""
        return authorize_read_context(
            auth_context=auth_context,
            required_capability=required_capability,
            authorization_verifier=authorization_verifier,
        )

    async def _run_read_transaction(
        self,
        *,
        auth_context: ReadAuthorizationContext,
        op: Callable[[RCAReadRepository], Awaitable[_T]],
        observer: RCAObserver | None = None,
        parent_operation_id: str | None = None,
        observation_provenance: RCAObservationProvenance | None = None,
    ) -> _T:
        """Execute one short READ ONLY transaction with role + tenant binding."""
        obs = self._resolve_observer(observer)
        if obs is None:
            try:
                async with self._session_factory() as session:
                    async with session.begin():
                        repo = self._repository_factory(
                            session,
                            auth_context.trusted_tenant_id,
                            auth_context.trusted_environment,
                        )
                        await repo.enforce_read_only_transaction()
                        return await op(repo)
            except RCAReadError:
                raise
            except Exception as exc:
                raise translate_rca_read_db_error(exc) from exc

        from app.rca.observability import safe_merge_provenance

        tx_prov = safe_merge_provenance(
            observation_provenance,
            tenant_id=str(auth_context.trusted_tenant_id),
            environment=auth_context.trusted_environment,
        )
        with obs.operation(
            "read.transaction",
            route="READ_TRANSACTION",
            provenance=tx_prov,
            parent_operation_id=parent_operation_id,
        ) as span:
            try:
                async with self._session_factory() as session:
                    async with session.begin():
                        repo = self._repository_factory(
                            session,
                            auth_context.trusted_tenant_id,
                            auth_context.trusted_environment,
                        )
                        await repo.enforce_read_only_transaction()
                        return await op(repo)
            except RCAReadError as exc:
                try:
                    code, rec = _classify_read_exception(exc)
                    span.classify_failure(failure_code=code, recoverable=rec)
                except Exception:
                    pass
                raise
            except Exception as exc:
                translated = translate_rca_read_db_error(exc)
                try:
                    code, rec = _classify_read_exception(translated)
                    span.classify_failure(failure_code=code, recoverable=rec)
                except Exception:
                    pass
                raise translated from exc

    async def _observe_read(
        self,
        *,
        operation: str,
        route: str,
        observer: RCAObserver | None,
        parent_operation_id: str | None,
        observation_provenance: RCAObservationProvenance | None,
        body: Callable[[RCAObserver | None, Any | None, Any | None], Awaitable[_T]],
    ) -> _T:
        obs = self._resolve_observer(observer)
        if obs is None:
            return await body(None, None, None)
        from app.rca.observability import safe_merge_provenance

        op_prov = safe_merge_provenance(observation_provenance)
        with obs.operation(
            operation,
            route=route,
            provenance=op_prov,
            parent_operation_id=parent_operation_id,
        ) as span:
            try:
                return await body(obs, span, op_prov)
            except BaseException as exc:
                try:
                    code, rec = _classify_read_exception(exc)
                    span.classify_failure(failure_code=code, recoverable=rec)
                except Exception:
                    pass
                raise

    # ------------------------------------------------------------------------
    # CURRENT, EXACT-REVISION & HISTORICAL PROJECTIONS (D510-01 .. D510-08)
    # ------------------------------------------------------------------------

    async def read_current_incident_rca(
        self,
        *,
        query: CurrentIncidentRCAQuery,
        auth_context: ReadAuthorizationContext,
        authorization_verifier: ReadAuthorizationVerifier,
        observer: RCAObserver | None = None,
        parent_operation_id: str | None = None,
        observation_provenance: RCAObservationProvenance | None = None,
    ) -> RCAAnalysisReadView:
        """D510-01: Reconcile and project current incident RCA (zero stale fallback)."""

        async def _body(
            obs: RCAObserver | None, span: Any | None, op_prov: Any | None
        ) -> RCAAnalysisReadView:
            from app.rca.observability import safe_merge_provenance

            auth = self._authorize(
                auth_context=auth_context,
                required_capability=ReadCapability.RCA_READ_CURRENT,
                authorization_verifier=authorization_verifier,
            )
            if span is not None and op_prov is not None:
                op_prov = safe_merge_provenance(
                    op_prov,
                    tenant_id=str(auth.trusted_tenant_id),
                    environment=auth.trusted_environment,
                )
                span.bind(op_prov)
            owned_query = validate_read_query(query, CurrentIncidentRCAQuery)
            if span is not None and op_prov is not None:
                op_prov = safe_merge_provenance(
                    op_prov, incident_id=str(owned_query.incident_id)
                )
                span.bind(op_prov)

            snap = await self._run_read_transaction(
                auth_context=auth,
                op=lambda repo: repo.load_current_incident_rca(
                    incident_id=owned_query.incident_id
                ),
                observer=obs,
                parent_operation_id=span.operation_id if span is not None else None,
                observation_provenance=op_prov,
            )

            if not snap.incident_found:
                view = RCAAnalysisReadView(
                    selection_mode=ReadSelectionMode.CURRENT,
                    resolution_state=ReadResolutionState.INCIDENT_NOT_FOUND,
                    pending_reason=None,
                    tenant_id=auth.trusted_tenant_id,
                    environment=auth.trusted_environment,
                    incident_id=owned_query.incident_id,
                    phase6_handoff_eligible=False,
                    phase6_handoff_ineligible_reason=Phase6HandoffIneligibleReason.ANALYSIS_NOT_FOUND,
                )
                serialize_read_contract(view)
                if span is not None:
                    span.set_fields(
                        business_reason=view.resolution_state.value,
                        reported_failure_count=0,
                    )
                return view

            if snap.authoritative_incident_revision is None:
                raise RCAReadCorruptionError(
                    "Found incident snapshot is missing authoritative_incident_revision"
                )

            if snap.registration is None:
                is_newer_rev = (
                    snap.target is not None
                    and snap.target.current_incident_revision is not None
                    and snap.authoritative_incident_revision
                    > snap.target.current_incident_revision
                )
                pending_reason = (
                    PendingAnalysisReason.NEWER_REVISION_PENDING
                    if is_newer_rev
                    else PendingAnalysisReason.NO_ANALYSIS_REGISTERED
                )
                view = RCAAnalysisReadView(
                    selection_mode=ReadSelectionMode.CURRENT,
                    resolution_state=ReadResolutionState.PENDING_ANALYSIS,
                    pending_reason=pending_reason,
                    tenant_id=auth.trusted_tenant_id,
                    environment=auth.trusted_environment,
                    incident_id=owned_query.incident_id,
                    authoritative_incident_revision=snap.authoritative_incident_revision,
                    selected_incident_revision=snap.authoritative_incident_revision,
                    is_current=False,
                    is_latest_for_revision=False,
                    stale_due_to_newer_incident_revision=False,
                    is_superseded=False,
                    phase6_handoff_eligible=False,
                    phase6_handoff_ineligible_reason=Phase6HandoffIneligibleReason.ANALYSIS_PENDING,
                )
                serialize_read_contract(view)
                if span is not None:
                    span.set_fields(
                        business_reason=view.resolution_state.value,
                        reported_failure_count=0,
                    )
                return view

            auth_rev = snap.authoritative_incident_revision
            reg = snap.registration
            proj_prov = (
                safe_merge_provenance(
                    op_prov,
                    analysis_id=str(reg.analysis_id),
                    incident_revision=reg.identity.incident_revision,
                )
                if obs is not None and op_prov is not None
                else None
            )
            view = _observe_projection(
                obs,
                "projection.project_persisted_analysis_to_read_view",
                "READ_PROJECT_ANALYSIS",
                proj_prov,
                span.operation_id if span is not None else None,
                lambda: project_persisted_analysis_to_read_view(
                    selection_mode=ReadSelectionMode.CURRENT,
                    trusted_tenant_id=auth.trusted_tenant_id,
                    trusted_environment=auth.trusted_environment,
                    authoritative_incident_revision=auth_rev,
                    registration=reg,
                    result_record=snap.result_record,
                    target=snap.target,
                    supersession=snap.supersession,
                    is_latest_for_revision=snap.is_latest_for_revision,
                    include_evidence=owned_query.include_evidence,
                    evidence_page_size=owned_query.evidence_page_size,
                ),
            )
            if span is not None and proj_prov is not None:
                span.bind(proj_prov)
                span.set_fields(
                    business_reason=view.resolution_state.value,
                    reported_failure_count=0,
                )
            return view

        return await self._observe_read(
            operation="read.read_current_incident_rca",
            route="READ_READ_CURRENT_INCIDENT_RCA",
            observer=observer,
            parent_operation_id=parent_operation_id,
            observation_provenance=observation_provenance,
            body=_body,
        )

    async def read_incident_revision_rca(
        self,
        *,
        query: ExactRevisionRCAQuery,
        auth_context: ReadAuthorizationContext,
        authorization_verifier: ReadAuthorizationVerifier,
        observer: RCAObserver | None = None,
        parent_operation_id: str | None = None,
        observation_provenance: RCAObservationProvenance | None = None,
    ) -> RCAAnalysisReadView:
        """D510-02/03: Project exact incident revision or exact (revision, generation)."""

        async def _body(
            obs: RCAObserver | None, span: Any | None, op_prov: Any | None
        ) -> RCAAnalysisReadView:
            from app.rca.observability import safe_merge_provenance

            auth = self._authorize(
                auth_context=auth_context,
                required_capability=ReadCapability.RCA_READ_HISTORY,
                authorization_verifier=authorization_verifier,
            )
            if span is not None and op_prov is not None:
                op_prov = safe_merge_provenance(
                    op_prov,
                    tenant_id=str(auth.trusted_tenant_id),
                    environment=auth.trusted_environment,
                )
                span.bind(op_prov)
            owned_query = validate_read_query(query, ExactRevisionRCAQuery)
            if span is not None and op_prov is not None:
                op_prov = safe_merge_provenance(
                    op_prov,
                    incident_id=str(owned_query.incident_id),
                    incident_revision=owned_query.incident_revision,
                )
                span.bind(op_prov)

            snap = await self._run_read_transaction(
                auth_context=auth,
                op=lambda repo: repo.load_incident_revision_rca(
                    incident_id=owned_query.incident_id,
                    incident_revision=owned_query.incident_revision,
                    generation=owned_query.generation,
                ),
                observer=obs,
                parent_operation_id=span.operation_id if span is not None else None,
                observation_provenance=op_prov,
            )

            if not snap.incident_found:
                view = RCAAnalysisReadView(
                    selection_mode=ReadSelectionMode.EXACT_REVISION,
                    resolution_state=ReadResolutionState.INCIDENT_NOT_FOUND,
                    pending_reason=None,
                    tenant_id=auth.trusted_tenant_id,
                    environment=auth.trusted_environment,
                    incident_id=owned_query.incident_id,
                    phase6_handoff_eligible=False,
                    phase6_handoff_ineligible_reason=Phase6HandoffIneligibleReason.ANALYSIS_NOT_FOUND,
                )
                serialize_read_contract(view)
                if span is not None:
                    span.set_fields(
                        business_reason=view.resolution_state.value,
                        reported_failure_count=0,
                    )
                return view

            if snap.authoritative_incident_revision is None:
                raise RCAReadCorruptionError(
                    "Found incident snapshot is missing authoritative_incident_revision"
                )

            if not snap.revision_found:
                view = RCAAnalysisReadView(
                    selection_mode=ReadSelectionMode.EXACT_REVISION,
                    resolution_state=ReadResolutionState.REVISION_NOT_FOUND,
                    pending_reason=None,
                    tenant_id=auth.trusted_tenant_id,
                    environment=auth.trusted_environment,
                    incident_id=owned_query.incident_id,
                    authoritative_incident_revision=snap.authoritative_incident_revision,
                    selected_incident_revision=owned_query.incident_revision,
                    phase6_handoff_eligible=False,
                    phase6_handoff_ineligible_reason=Phase6HandoffIneligibleReason.ANALYSIS_NOT_FOUND,
                )
                serialize_read_contract(view)
                if span is not None:
                    span.set_fields(
                        business_reason=view.resolution_state.value,
                        reported_failure_count=0,
                    )
                return view

            if snap.registration is None:
                if owned_query.generation is not None:
                    view = RCAAnalysisReadView(
                        selection_mode=ReadSelectionMode.EXACT_REVISION,
                        resolution_state=ReadResolutionState.ANALYSIS_NOT_FOUND,
                        pending_reason=None,
                        tenant_id=auth.trusted_tenant_id,
                        environment=auth.trusted_environment,
                        incident_id=owned_query.incident_id,
                        authoritative_incident_revision=snap.authoritative_incident_revision,
                        selected_incident_revision=owned_query.incident_revision,
                        phase6_handoff_eligible=False,
                        phase6_handoff_ineligible_reason=Phase6HandoffIneligibleReason.ANALYSIS_NOT_FOUND,
                    )
                    serialize_read_contract(view)
                    if span is not None:
                        span.set_fields(
                            business_reason=view.resolution_state.value,
                            reported_failure_count=0,
                        )
                    return view

                stale = (
                    owned_query.incident_revision < snap.authoritative_incident_revision
                )
                view = RCAAnalysisReadView(
                    selection_mode=ReadSelectionMode.EXACT_REVISION,
                    resolution_state=ReadResolutionState.PENDING_ANALYSIS,
                    pending_reason=PendingAnalysisReason.NO_ANALYSIS_REGISTERED,
                    tenant_id=auth.trusted_tenant_id,
                    environment=auth.trusted_environment,
                    incident_id=owned_query.incident_id,
                    authoritative_incident_revision=snap.authoritative_incident_revision,
                    selected_incident_revision=owned_query.incident_revision,
                    is_current=False,
                    is_latest_for_revision=False,
                    stale_due_to_newer_incident_revision=stale,
                    is_superseded=False,
                    phase6_handoff_eligible=False,
                    phase6_handoff_ineligible_reason=Phase6HandoffIneligibleReason.ANALYSIS_PENDING,
                )
                serialize_read_contract(view)
                if span is not None:
                    span.set_fields(
                        business_reason=view.resolution_state.value,
                        reported_failure_count=0,
                    )
                return view

            auth_rev = snap.authoritative_incident_revision
            reg = snap.registration
            proj_prov = (
                safe_merge_provenance(
                    op_prov,
                    analysis_id=str(reg.analysis_id),
                )
                if obs is not None and op_prov is not None
                else None
            )
            view = _observe_projection(
                obs,
                "projection.project_persisted_analysis_to_read_view",
                "READ_PROJECT_ANALYSIS",
                proj_prov,
                span.operation_id if span is not None else None,
                lambda: project_persisted_analysis_to_read_view(
                    selection_mode=ReadSelectionMode.EXACT_REVISION,
                    trusted_tenant_id=auth.trusted_tenant_id,
                    trusted_environment=auth.trusted_environment,
                    authoritative_incident_revision=auth_rev,
                    registration=reg,
                    result_record=snap.result_record,
                    target=snap.target,
                    supersession=snap.supersession,
                    is_latest_for_revision=snap.is_latest_for_revision,
                    include_evidence=owned_query.include_evidence,
                    evidence_page_size=owned_query.evidence_page_size,
                ),
            )
            if span is not None and proj_prov is not None:
                span.bind(proj_prov)
                span.set_fields(
                    business_reason=view.resolution_state.value,
                    reported_failure_count=0,
                )
            return view

        return await self._observe_read(
            operation="read.read_incident_revision_rca",
            route="READ_READ_INCIDENT_REVISION_RCA",
            observer=observer,
            parent_operation_id=parent_operation_id,
            observation_provenance=observation_provenance,
            body=_body,
        )

    async def read_analysis(
        self,
        *,
        query: HistoricalAnalysisQuery,
        auth_context: ReadAuthorizationContext,
        authorization_verifier: ReadAuthorizationVerifier,
        observer: RCAObserver | None = None,
        parent_operation_id: str | None = None,
        observation_provenance: RCAObservationProvenance | None = None,
    ) -> RCAAnalysisReadView:
        """D510-03: Project immutable historical analysis by deterministic analysis_id."""

        async def _body(
            obs: RCAObserver | None, span: Any | None, op_prov: Any | None
        ) -> RCAAnalysisReadView:
            from app.rca.observability import safe_merge_provenance

            auth = self._authorize(
                auth_context=auth_context,
                required_capability=ReadCapability.RCA_READ_HISTORY,
                authorization_verifier=authorization_verifier,
            )
            if span is not None and op_prov is not None:
                op_prov = safe_merge_provenance(
                    op_prov,
                    tenant_id=str(auth.trusted_tenant_id),
                    environment=auth.trusted_environment,
                )
                span.bind(op_prov)
            owned_query = validate_read_query(query, HistoricalAnalysisQuery)
            if span is not None and op_prov is not None:
                q_fields: dict[str, Any] = {"analysis_id": str(owned_query.analysis_id)}
                if owned_query.expected_incident_id is not None:
                    q_fields["incident_id"] = str(owned_query.expected_incident_id)
                op_prov = safe_merge_provenance(op_prov, **q_fields)
                span.bind(op_prov)

            snap = await self._run_read_transaction(
                auth_context=auth,
                op=lambda repo: repo.load_analysis_by_id(
                    analysis_id=owned_query.analysis_id,
                    expected_incident_id=owned_query.expected_incident_id,
                ),
                observer=obs,
                parent_operation_id=span.operation_id if span is not None else None,
                observation_provenance=op_prov,
            )

            if not snap.found:
                view = RCAAnalysisReadView(
                    selection_mode=ReadSelectionMode.HISTORICAL_BY_ID,
                    resolution_state=ReadResolutionState.ANALYSIS_NOT_FOUND,
                    pending_reason=None,
                    tenant_id=auth.trusted_tenant_id,
                    environment=auth.trusted_environment,
                    incident_id=owned_query.expected_incident_id,
                    phase6_handoff_eligible=False,
                    phase6_handoff_ineligible_reason=Phase6HandoffIneligibleReason.ANALYSIS_NOT_FOUND,
                )
                serialize_read_contract(view)
                if span is not None:
                    span.set_fields(
                        business_reason=view.resolution_state.value,
                        reported_failure_count=0,
                    )
                return view

            if (
                snap.registration is None
                or snap.authoritative_incident_revision is None
            ):
                raise RCAReadCorruptionError(
                    "Found analysis snapshot is missing registration or authoritative revision"
                )

            auth_rev = snap.authoritative_incident_revision
            reg = snap.registration
            proj_prov = (
                safe_merge_provenance(
                    op_prov,
                    incident_id=str(reg.identity.incident_id),
                    incident_revision=reg.identity.incident_revision,
                    analysis_id=str(reg.analysis_id),
                )
                if obs is not None and op_prov is not None
                else None
            )
            view = _observe_projection(
                obs,
                "projection.project_persisted_analysis_to_read_view",
                "READ_PROJECT_ANALYSIS",
                proj_prov,
                span.operation_id if span is not None else None,
                lambda: project_persisted_analysis_to_read_view(
                    selection_mode=ReadSelectionMode.HISTORICAL_BY_ID,
                    trusted_tenant_id=auth.trusted_tenant_id,
                    trusted_environment=auth.trusted_environment,
                    authoritative_incident_revision=auth_rev,
                    registration=reg,
                    result_record=snap.result_record,
                    target=snap.target,
                    supersession=snap.supersession,
                    is_latest_for_revision=snap.is_latest_for_revision,
                    include_evidence=owned_query.include_evidence,
                    evidence_page_size=owned_query.evidence_page_size,
                ),
            )
            if span is not None and proj_prov is not None:
                span.bind(proj_prov)
                span.set_fields(
                    business_reason=view.resolution_state.value,
                    reported_failure_count=0,
                )
            return view

        return await self._observe_read(
            operation="read.read_analysis",
            route="READ_READ_ANALYSIS",
            observer=observer,
            parent_operation_id=parent_operation_id,
            observation_provenance=observation_provenance,
            body=_body,
        )

    # ------------------------------------------------------------------------
    # KEYSET-PAGINATED HISTORY & EVIDENCE PROJECTIONS (D510-04, D510-13..15)
    # ------------------------------------------------------------------------

    async def list_incident_rca_history(
        self,
        *,
        query: IncidentRCAHistoryQuery,
        auth_context: ReadAuthorizationContext,
        authorization_verifier: ReadAuthorizationVerifier,
        observer: RCAObserver | None = None,
        parent_operation_id: str | None = None,
        observation_provenance: RCAObservationProvenance | None = None,
    ) -> RCAHistoryPage:
        """D510-04/13: Keyset-paginated incident RCA history ordered (rev DESC, gen DESC, aid ASC)."""

        async def _body(
            obs: RCAObserver | None, span: Any | None, op_prov: Any | None
        ) -> RCAHistoryPage:
            from app.rca.observability import safe_merge_provenance

            auth = self._authorize(
                auth_context=auth_context,
                required_capability=ReadCapability.RCA_READ_HISTORY,
                authorization_verifier=authorization_verifier,
            )
            if span is not None and op_prov is not None:
                op_prov = safe_merge_provenance(
                    op_prov,
                    tenant_id=str(auth.trusted_tenant_id),
                    environment=auth.trusted_environment,
                )
                span.bind(op_prov)
            owned_query = validate_read_query(query, IncidentRCAHistoryQuery)
            if span is not None and op_prov is not None:
                op_prov = safe_merge_provenance(
                    op_prov, incident_id=str(owned_query.incident_id)
                )
                span.bind(op_prov)
            binding = compute_history_cursor_binding(
                trusted_tenant_id=auth.trusted_tenant_id,
                trusted_environment=auth.trusted_environment,
                query=owned_query,
            )
            decoded_cursor: ReadQueryCursor | None = None
            if owned_query.cursor is not None:
                decoded_cursor = decode_and_verify_read_cursor(
                    token=owned_query.cursor,
                    expected_kind=ReadCursorKind.HISTORY,
                    expected_binding_sha256=binding,
                )

            snap = await self._run_read_transaction(
                auth_context=auth,
                op=lambda repo: repo.list_incident_analyses_page(
                    query=owned_query,
                    decoded_cursor=decoded_cursor,
                ),
                observer=obs,
                parent_operation_id=span.operation_id if span is not None else None,
                observation_provenance=op_prov,
            )

            if not snap.incident_found:
                page = RCAHistoryPage(
                    resolution_state=ReadResolutionState.INCIDENT_NOT_FOUND,
                    tenant_id=auth.trusted_tenant_id,
                    environment=auth.trusted_environment,
                    incident_id=owned_query.incident_id,
                    authoritative_incident_revision=None,
                    items=(),
                    page_size=owned_query.page_size,
                    has_more=False,
                    next_cursor=None,
                )
                serialize_read_contract(page)
                if span is not None:
                    span.set_fields(
                        business_reason=page.resolution_state.value,
                        reported_failure_count=0,
                    )
                return page

            if snap.authoritative_incident_revision is None:
                raise RCAReadCorruptionError(
                    "History page snapshot is missing authoritative_incident_revision"
                )

            projected_items = []
            for entry in snap.entries:
                item_prov = (
                    safe_merge_provenance(
                        op_prov,
                        analysis_id=str(entry.registration.analysis_id),
                        incident_revision=entry.registration.identity.incident_revision,
                    )
                    if obs is not None and op_prov is not None
                    else None
                )
                projected_items.append(
                    _observe_projection(
                        obs,
                        "projection.project_history_item",
                        "READ_PROJECT_HISTORY",
                        item_prov,
                        span.operation_id if span is not None else None,
                        lambda e=entry: project_history_item(  # type: ignore[misc]
                            trusted_tenant_id=auth.trusted_tenant_id,
                            trusted_environment=auth.trusted_environment,
                            authoritative_incident_revision=snap.authoritative_incident_revision,
                            registration=e.registration,
                            result_record=e.result_record,
                            target=snap.target,
                            supersession=e.supersession,
                            is_latest_for_revision=e.is_latest_for_revision,
                        ),
                    )
                )
            items = tuple(projected_items)

            next_cursor: str | None = None
            if snap.has_more and items:
                last = items[-1]
                next_cursor = encode_read_cursor(
                    ReadQueryCursor(
                        kind=ReadCursorKind.HISTORY,
                        query_binding_sha256=binding,
                        last_incident_revision=last.incident_revision,
                        last_generation=last.generation,
                        last_analysis_id=last.analysis_id,
                    )
                )

            page = RCAHistoryPage(
                resolution_state=ReadResolutionState.AVAILABLE,
                tenant_id=auth.trusted_tenant_id,
                environment=auth.trusted_environment,
                incident_id=owned_query.incident_id,
                authoritative_incident_revision=snap.authoritative_incident_revision,
                items=items,
                page_size=owned_query.page_size,
                has_more=bool(snap.has_more and items),
                next_cursor=next_cursor,
            )
            serialize_read_contract(page)
            if span is not None:
                span.set_fields(
                    business_reason=page.resolution_state.value,
                    reported_failure_count=0,
                )
            return page

        return await self._observe_read(
            operation="read.list_incident_rca_history",
            route="READ_LIST_INCIDENT_RCA_HISTORY",
            observer=observer,
            parent_operation_id=parent_operation_id,
            observation_provenance=observation_provenance,
            body=_body,
        )

    async def read_analysis_evidence_page(
        self,
        *,
        query: AnalysisEvidencePageQuery,
        auth_context: ReadAuthorizationContext,
        authorization_verifier: ReadAuthorizationVerifier,
        observer: RCAObserver | None = None,
        parent_operation_id: str | None = None,
        observation_provenance: RCAObservationProvenance | None = None,
    ) -> RCAEvidencePage:
        """D510-14/15: Bounded keyset-paginated evidence projection for an analysis."""

        async def _body(
            obs: RCAObserver | None, span: Any | None, op_prov: Any | None
        ) -> RCAEvidencePage:
            from app.rca.observability import safe_merge_provenance

            auth = self._authorize(
                auth_context=auth_context,
                required_capability=ReadCapability.RCA_READ_EVIDENCE,
                authorization_verifier=authorization_verifier,
            )
            if span is not None and op_prov is not None:
                op_prov = safe_merge_provenance(
                    op_prov,
                    tenant_id=str(auth.trusted_tenant_id),
                    environment=auth.trusted_environment,
                )
                span.bind(op_prov)
            owned_query = validate_read_query(query, AnalysisEvidencePageQuery)
            if span is not None and op_prov is not None:
                q_fields: dict[str, Any] = {"analysis_id": str(owned_query.analysis_id)}
                if owned_query.expected_incident_id is not None:
                    q_fields["incident_id"] = str(owned_query.expected_incident_id)
                op_prov = safe_merge_provenance(op_prov, **q_fields)
                span.bind(op_prov)
            if owned_query.cursor is not None:
                _validate_evidence_cursor_syntax_pre_sql(owned_query.cursor)

            snap = await self._run_read_transaction(
                auth_context=auth,
                op=lambda repo: repo.load_analysis_for_evidence_page(
                    analysis_id=owned_query.analysis_id,
                    expected_incident_id=owned_query.expected_incident_id,
                ),
                observer=obs,
                parent_operation_id=span.operation_id if span is not None else None,
                observation_provenance=op_prov,
            )

            if not snap.analysis_found:
                if owned_query.cursor is not None:
                    raise RCAReadCursorError(
                        "Cursor does not match trusted scope or committed analysis",
                        error_code=ReadErrorCode.CURSOR_BINDING_MISMATCH,
                        reason="CURSOR_BINDING_MISMATCH",
                    )
                page = RCAEvidencePage(
                    resolution_state=ReadResolutionState.ANALYSIS_NOT_FOUND,
                    tenant_id=auth.trusted_tenant_id,
                    environment=auth.trusted_environment,
                    incident_id=owned_query.expected_incident_id,
                    analysis_id=owned_query.analysis_id,
                    result_fingerprint=None,
                    role_filter=owned_query.role_filter,
                    candidate_id=owned_query.candidate_id,
                    source_filter=owned_query.source_filter,
                    items=(),
                    total_count=0,
                    page_size=owned_query.page_size,
                    has_more=False,
                    next_cursor=None,
                )
                serialize_read_contract(page)
                if span is not None:
                    span.set_fields(
                        business_reason=page.resolution_state.value,
                        reported_failure_count=0,
                    )
                return page

            if snap.registration is None:
                raise RCAReadCorruptionError(
                    "Found evidence source snapshot is missing analysis registration"
                )

            if snap.result_record is None:
                if owned_query.cursor is not None:
                    raise RCAReadCursorError(
                        "Cursor does not match trusted scope or committed analysis",
                        error_code=ReadErrorCode.CURSOR_BINDING_MISMATCH,
                        reason="CURSOR_BINDING_MISMATCH",
                    )
                page = RCAEvidencePage(
                    resolution_state=ReadResolutionState.PENDING_ANALYSIS,
                    tenant_id=auth.trusted_tenant_id,
                    environment=auth.trusted_environment,
                    incident_id=snap.registration.identity.incident_id,
                    analysis_id=snap.registration.analysis_id,
                    result_fingerprint=None,
                    role_filter=owned_query.role_filter,
                    candidate_id=owned_query.candidate_id,
                    source_filter=owned_query.source_filter,
                    items=(),
                    total_count=0,
                    page_size=owned_query.page_size,
                    has_more=False,
                    next_cursor=None,
                )
                serialize_read_contract(page)
                if span is not None:
                    span.set_fields(
                        business_reason=page.resolution_state.value,
                        reported_failure_count=0,
                    )
                return page

            res_record = snap.result_record
            proj_prov = (
                safe_merge_provenance(
                    op_prov,
                    incident_id=str(snap.registration.identity.incident_id),
                    incident_revision=snap.registration.identity.incident_revision,
                    analysis_id=str(snap.registration.analysis_id),
                )
                if obs is not None and op_prov is not None
                else None
            )
            try:
                page = _observe_projection(
                    obs,
                    "projection.project_evidence_page",
                    "READ_PROJECT_EVIDENCE",
                    proj_prov,
                    span.operation_id if span is not None else None,
                    lambda: project_evidence_page(
                        trusted_tenant_id=auth.trusted_tenant_id,
                        trusted_environment=auth.trusted_environment,
                        analysis=res_record.analysis,
                        query=owned_query,
                    ),
                )
            except RCAReadError:
                raise
            except (BlastRadiusLimitError, RCALimitError) as exc:
                raise RCAReadLimitError() from exc
            if span is not None and proj_prov is not None:
                span.bind(proj_prov)
                span.set_fields(
                    business_reason=page.resolution_state.value,
                    reported_failure_count=0,
                )
            return page

        return await self._observe_read(
            operation="read.read_analysis_evidence_page",
            route="READ_READ_ANALYSIS_EVIDENCE_PAGE",
            observer=observer,
            parent_operation_id=parent_operation_id,
            observation_provenance=observation_provenance,
            body=_body,
        )

    # ------------------------------------------------------------------------
    # DETACHED PHASE 6 HANDOFF EXPORT (D510-17 .. D510-19)
    # ------------------------------------------------------------------------

    async def export_current_phase6_handoff(
        self,
        *,
        query: Phase6HandoffExportQuery,
        auth_context: ReadAuthorizationContext,
        authorization_verifier: ReadAuthorizationVerifier,
        observer: RCAObserver | None = None,
        parent_operation_id: str | None = None,
        observation_provenance: RCAObservationProvenance | None = None,
    ) -> Phase6RCAHandoff:
        """D510-17: Export detached Phase6RCAHandoff for reconciled current incident RCA."""

        async def _body(
            obs: RCAObserver | None, span: Any | None, op_prov: Any | None
        ) -> Phase6RCAHandoff:
            from app.rca.observability import safe_merge_provenance

            auth = self._authorize(
                auth_context=auth_context,
                required_capability=ReadCapability.RCA_EXPORT_PHASE6_HANDOFF,
                authorization_verifier=authorization_verifier,
            )
            if span is not None and op_prov is not None:
                op_prov = safe_merge_provenance(
                    op_prov,
                    tenant_id=str(auth.trusted_tenant_id),
                    environment=auth.trusted_environment,
                )
                span.bind(op_prov)
            owned_query = validate_read_query(query, Phase6HandoffExportQuery)
            if owned_query.incident_id is None or owned_query.allow_superseded:
                raise RCAReadInputError(
                    "Current Phase 6 handoff export requires incident_id with allow_superseded=False"
                )
            incident_id = owned_query.incident_id
            if span is not None and op_prov is not None:
                op_prov = safe_merge_provenance(op_prov, incident_id=str(incident_id))
                span.bind(op_prov)

            snap = await self._run_read_transaction(
                auth_context=auth,
                op=lambda repo: repo.load_current_incident_rca(incident_id=incident_id),
                observer=obs,
                parent_operation_id=span.operation_id if span is not None else None,
                observation_provenance=op_prov,
            )

            if not snap.incident_found:
                raise RCAPhase6HandoffIneligibleError(
                    Phase6HandoffIneligibleReason.ANALYSIS_NOT_FOUND
                )
            if snap.authoritative_incident_revision is None:
                raise RCAReadCorruptionError(
                    "Found incident snapshot is missing authoritative_incident_revision"
                )
            if snap.registration is None or snap.result_record is None:
                raise RCAPhase6HandoffIneligibleError(
                    Phase6HandoffIneligibleReason.ANALYSIS_PENDING
                )

            _validate_export_target_and_supersession(
                trusted_tenant_id=auth.trusted_tenant_id,
                trusted_environment=auth.trusted_environment,
                authoritative_incident_revision=snap.authoritative_incident_revision,
                registration=snap.registration,
                result_record=snap.result_record,
                target=snap.target,
                supersession=snap.supersession,
            )
            if (
                snap.supersession is not None
                or snap.target is None
                or snap.target.current_analysis_id != snap.registration.analysis_id
                or snap.target.current_incident_revision
                != snap.authoritative_incident_revision
            ):
                raise RCAReadCorruptionError(
                    "Current incident export snapshot disagrees with active incident target"
                )

            analysis = snap.result_record.analysis
            res_state = (
                ReadResolutionState.TERMINAL_FAILED
                if analysis.status is AnalysisStatus.FAILED
                else ReadResolutionState.AVAILABLE
            )
            build_ctx = Phase6HandoffBuildContext(
                trusted_tenant_id=auth.trusted_tenant_id,
                trusted_environment=auth.trusted_environment,
                authoritative_incident_revision=snap.authoritative_incident_revision,
                is_current=True,
                allow_superseded=False,
            )
            proj_prov = (
                safe_merge_provenance(
                    op_prov,
                    analysis_id=str(snap.registration.analysis_id),
                    incident_revision=snap.registration.identity.incident_revision,
                )
                if obs is not None and op_prov is not None
                else None
            )
            handoff = _observe_projection(
                obs,
                "projection.phase6",
                "PHASE6_EXPORT_CURRENT",
                proj_prov,
                span.operation_id if span is not None else None,
                lambda: build_phase6_handoff(
                    analysis=analysis,
                    build_context=build_ctx,
                    resolution_state=res_state,
                ),
            )
            if span is not None and proj_prov is not None:
                span.bind(proj_prov)
                span.set_fields(reported_failure_count=0)
            return handoff

        return await self._observe_read(
            operation="read.export_current_phase6_handoff",
            route="READ_EXPORT_CURRENT_PHASE6_HANDOFF",
            observer=observer,
            parent_operation_id=parent_operation_id,
            observation_provenance=observation_provenance,
            body=_body,
        )

    async def export_phase6_handoff_for_analysis(
        self,
        *,
        query: Phase6HandoffExportQuery,
        auth_context: ReadAuthorizationContext,
        authorization_verifier: ReadAuthorizationVerifier,
        observer: RCAObserver | None = None,
        parent_operation_id: str | None = None,
        observation_provenance: RCAObservationProvenance | None = None,
    ) -> Phase6RCAHandoff:
        """D510-17: Export detached Phase6RCAHandoff for a specific analysis_id."""

        async def _body(
            obs: RCAObserver | None, span: Any | None, op_prov: Any | None
        ) -> Phase6RCAHandoff:
            from app.rca.observability import safe_merge_provenance

            auth = self._authorize(
                auth_context=auth_context,
                required_capability=ReadCapability.RCA_EXPORT_PHASE6_HANDOFF,
                authorization_verifier=authorization_verifier,
            )
            if span is not None and op_prov is not None:
                op_prov = safe_merge_provenance(
                    op_prov,
                    tenant_id=str(auth.trusted_tenant_id),
                    environment=auth.trusted_environment,
                )
                span.bind(op_prov)
            owned_query = validate_read_query(query, Phase6HandoffExportQuery)
            if owned_query.analysis_id is None:
                raise RCAReadInputError(
                    "Analysis Phase 6 handoff export requires analysis_id"
                )
            analysis_id = owned_query.analysis_id
            if span is not None and op_prov is not None:
                op_prov = safe_merge_provenance(op_prov, analysis_id=str(analysis_id))
                span.bind(op_prov)

            snap = await self._run_read_transaction(
                auth_context=auth,
                op=lambda repo: repo.load_analysis_for_handoff(analysis_id=analysis_id),
                observer=obs,
                parent_operation_id=span.operation_id if span is not None else None,
                observation_provenance=op_prov,
            )

            if not snap.found:
                raise RCAPhase6HandoffIneligibleError(
                    Phase6HandoffIneligibleReason.ANALYSIS_NOT_FOUND
                )
            if (
                snap.registration is None
                or snap.authoritative_incident_revision is None
            ):
                raise RCAReadCorruptionError(
                    "Found analysis snapshot is missing registration or authoritative revision"
                )
            if snap.result_record is None:
                raise RCAPhase6HandoffIneligibleError(
                    Phase6HandoffIneligibleReason.ANALYSIS_PENDING
                )

            _validate_export_target_and_supersession(
                trusted_tenant_id=auth.trusted_tenant_id,
                trusted_environment=auth.trusted_environment,
                authoritative_incident_revision=snap.authoritative_incident_revision,
                registration=snap.registration,
                result_record=snap.result_record,
                target=snap.target,
                supersession=snap.supersession,
            )

            reg = snap.registration
            analysis = snap.result_record.analysis
            is_stale = (
                reg.identity.incident_revision < snap.authoritative_incident_revision
            )
            is_current = (
                not is_stale
                and snap.supersession is None
                and snap.target is not None
                and snap.target.current_incident_revision
                == snap.authoritative_incident_revision
                and snap.target.current_analysis_id == reg.analysis_id
            )
            res_state = (
                ReadResolutionState.TERMINAL_FAILED
                if analysis.status is AnalysisStatus.FAILED
                else ReadResolutionState.AVAILABLE
            )
            build_ctx = Phase6HandoffBuildContext(
                trusted_tenant_id=auth.trusted_tenant_id,
                trusted_environment=auth.trusted_environment,
                authoritative_incident_revision=snap.authoritative_incident_revision,
                is_current=is_current,
                allow_superseded=owned_query.allow_superseded,
                superseded_by_analysis_id=(
                    snap.supersession.superseded_by_analysis_id
                    if snap.supersession is not None
                    else None
                ),
                supersession_reason=(
                    snap.supersession.supersession_reason
                    if snap.supersession is not None
                    else None
                ),
            )
            proj_prov = (
                safe_merge_provenance(
                    op_prov,
                    incident_id=str(reg.identity.incident_id),
                    incident_revision=reg.identity.incident_revision,
                    analysis_id=str(reg.analysis_id),
                )
                if obs is not None and op_prov is not None
                else None
            )
            handoff = _observe_projection(
                obs,
                "projection.phase6",
                "PHASE6_EXPORT_ANALYSIS",
                proj_prov,
                span.operation_id if span is not None else None,
                lambda: build_phase6_handoff(
                    analysis=analysis,
                    build_context=build_ctx,
                    resolution_state=res_state,
                ),
            )
            if span is not None and proj_prov is not None:
                span.bind(proj_prov)
                span.set_fields(reported_failure_count=0)
            return handoff

        return await self._observe_read(
            operation="read.export_phase6_handoff_for_analysis",
            route="READ_EXPORT_PHASE6_HANDOFF_FOR_ANALYSIS",
            observer=observer,
            parent_operation_id=parent_operation_id,
            observation_provenance=observation_provenance,
            body=_body,
        )


# ============================================================================
# MODULE-LEVEL INTERNAL CALLER ENTRY POINTS (A1-R1 SECTION 2.2 & 3.5)
# ============================================================================


async def read_current_incident_rca(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    query: CurrentIncidentRCAQuery,
    auth_context: ReadAuthorizationContext,
    authorization_verifier: ReadAuthorizationVerifier,
    repository_factory: ReadRepositoryFactory = SqlAlchemyRCAReadRepository,
    observer: RCAObserver | None = None,
) -> RCAAnalysisReadView:
    """Module-level internal entry point for current reconciled incident RCA."""
    service = RCAReadService(
        session_factory,
        repository_factory=repository_factory,
        observer=observer,
    )
    return await service.read_current_incident_rca(
        query=query,
        auth_context=auth_context,
        authorization_verifier=authorization_verifier,
    )


async def read_incident_revision_rca(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    query: ExactRevisionRCAQuery,
    auth_context: ReadAuthorizationContext,
    authorization_verifier: ReadAuthorizationVerifier,
    repository_factory: ReadRepositoryFactory = SqlAlchemyRCAReadRepository,
    observer: RCAObserver | None = None,
) -> RCAAnalysisReadView:
    """Module-level internal entry point for exact incident revision RCA."""
    service = RCAReadService(
        session_factory,
        repository_factory=repository_factory,
        observer=observer,
    )
    return await service.read_incident_revision_rca(
        query=query,
        auth_context=auth_context,
        authorization_verifier=authorization_verifier,
    )


async def read_analysis(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    query: HistoricalAnalysisQuery,
    auth_context: ReadAuthorizationContext,
    authorization_verifier: ReadAuthorizationVerifier,
    repository_factory: ReadRepositoryFactory = SqlAlchemyRCAReadRepository,
    observer: RCAObserver | None = None,
) -> RCAAnalysisReadView:
    """Module-level internal entry point for historical by-ID analysis inspection."""
    service = RCAReadService(
        session_factory,
        repository_factory=repository_factory,
        observer=observer,
    )
    return await service.read_analysis(
        query=query,
        auth_context=auth_context,
        authorization_verifier=authorization_verifier,
    )


async def list_incident_rca_history(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    query: IncidentRCAHistoryQuery,
    auth_context: ReadAuthorizationContext,
    authorization_verifier: ReadAuthorizationVerifier,
    repository_factory: ReadRepositoryFactory = SqlAlchemyRCAReadRepository,
    observer: RCAObserver | None = None,
) -> RCAHistoryPage:
    """Module-level internal entry point for keyset-paginated incident RCA history."""
    service = RCAReadService(
        session_factory,
        repository_factory=repository_factory,
        observer=observer,
    )
    return await service.list_incident_rca_history(
        query=query,
        auth_context=auth_context,
        authorization_verifier=authorization_verifier,
    )


async def read_analysis_evidence_page(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    query: AnalysisEvidencePageQuery,
    auth_context: ReadAuthorizationContext,
    authorization_verifier: ReadAuthorizationVerifier,
    repository_factory: ReadRepositoryFactory = SqlAlchemyRCAReadRepository,
    observer: RCAObserver | None = None,
) -> RCAEvidencePage:
    """Module-level internal entry point for bounded evidence pagination."""
    service = RCAReadService(
        session_factory,
        repository_factory=repository_factory,
        observer=observer,
    )
    return await service.read_analysis_evidence_page(
        query=query,
        auth_context=auth_context,
        authorization_verifier=authorization_verifier,
    )


async def export_current_phase6_handoff(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    query: Phase6HandoffExportQuery,
    auth_context: ReadAuthorizationContext,
    authorization_verifier: ReadAuthorizationVerifier,
    repository_factory: ReadRepositoryFactory = SqlAlchemyRCAReadRepository,
    observer: RCAObserver | None = None,
) -> Phase6RCAHandoff:
    """Module-level internal entry point for current incident Phase 6 handoff export."""
    service = RCAReadService(
        session_factory,
        repository_factory=repository_factory,
        observer=observer,
    )
    return await service.export_current_phase6_handoff(
        query=query,
        auth_context=auth_context,
        authorization_verifier=authorization_verifier,
    )


async def export_phase6_handoff_for_analysis(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    query: Phase6HandoffExportQuery,
    auth_context: ReadAuthorizationContext,
    authorization_verifier: ReadAuthorizationVerifier,
    repository_factory: ReadRepositoryFactory = SqlAlchemyRCAReadRepository,
    observer: RCAObserver | None = None,
) -> Phase6RCAHandoff:
    """Module-level internal entry point for analysis-specific Phase 6 handoff export."""
    service = RCAReadService(
        session_factory,
        repository_factory=repository_factory,
        observer=observer,
    )
    return await service.export_phase6_handoff_for_analysis(
        query=query,
        auth_context=auth_context,
        authorization_verifier=authorization_verifier,
    )


__all__ = [
    "RCAReadService",
    "ReadRepositoryFactory",
    "export_current_phase6_handoff",
    "export_phase6_handoff_for_analysis",
    "list_incident_rca_history",
    "read_analysis",
    "read_analysis_evidence_page",
    "read_current_incident_rca",
    "read_incident_revision_rca",
]
