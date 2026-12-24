"""Add Phase 6 knowledge metadata tables, constraints, RLS, and lifecycle guards.

Revision ID: 20261223_0006
Revises: 20261210_0005
Create Date: 2026-12-23
"""

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "20261223_0006"
down_revision: str | None = "20261210_0005"
branch_labels: Sequence[str] | None = None
depends_on: Sequence[str] | None = None

_TENANT_RLS_PREDICATE = (
    "tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid"
)

_LOCK_CHECK_PLPGSQL = """
    v_lock_classid := (
        pg_catalog.hashtext('aegisops:phase6:kb:tenant/v1')::bigint & 4294967295
    )::oid;
    v_lock_objid := (
        pg_catalog.hashtext(v_tenant_id::text)::bigint & 4294967295
    )::oid;
    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_locks l
        WHERE l.locktype = 'advisory'
          AND l.database = (
              SELECT d.oid
              FROM pg_catalog.pg_database d
              WHERE d.datname = pg_catalog.current_database()
          )
          AND l.classid = v_lock_classid
          AND l.objid = v_lock_objid
          AND l.objsubid = 2
          AND l.pid = pg_catalog.pg_backend_pid()
          AND l.mode = 'ExclusiveLock'
          AND l.granted
    ) THEN
        RAISE EXCEPTION 'Tenant advisory xact lock is required before mutating %', TG_TABLE_NAME
            USING ERRCODE = '55000';
    END IF;
"""

_GUARD_KB_SOURCE_CHANGE_SQL = f"""
CREATE OR REPLACE FUNCTION public.guard_kb_source_change()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
AS $$
DECLARE
    v_tenant_id uuid;
    v_lock_classid oid;
    v_lock_objid oid;
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'DELETE operation is prohibited on kb_sources'
            USING ERRCODE = '55000';
    END IF;

    IF TG_OP = 'INSERT' THEN
        v_tenant_id := NEW.tenant_id;
    ELSE
        v_tenant_id := OLD.tenant_id;
    END IF;
{_LOCK_CHECK_PLPGSQL}
    IF TG_OP = 'INSERT' THEN
        IF NEW.is_deleted IS DISTINCT FROM FALSE OR NEW.deleted_at IS NOT NULL THEN
            RAISE EXCEPTION 'kb_sources rows must be inserted active (is_deleted=false, deleted_at IS NULL)'
                USING ERRCODE = '55000';
        END IF;
        RETURN NEW;
    END IF;

    -- UPDATE: enforce immutable columns and one-way soft delete
    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.source_id IS DISTINCT FROM OLD.source_id
       OR NEW.schema_version IS DISTINCT FROM OLD.schema_version
       OR NEW.source_type IS DISTINCT FROM OLD.source_type
       OR NEW.canonical_source_key IS DISTINCT FROM OLD.canonical_source_key
       OR NEW.title IS DISTINCT FROM OLD.title
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'Immutable columns on kb_sources cannot be modified'
            USING ERRCODE = '55000';
    END IF;

    IF NEW.updated_at < OLD.updated_at THEN
        RAISE EXCEPTION 'kb_sources.updated_at cannot regress'
            USING ERRCODE = '55000';
    END IF;

    IF OLD.is_deleted THEN
        RAISE EXCEPTION 'Soft-deleted kb_sources row cannot be modified or resurrected'
            USING ERRCODE = '55000';
    END IF;

    IF NEW.is_deleted IS DISTINCT FROM TRUE OR NEW.deleted_at IS NULL THEN
        RAISE EXCEPTION 'kb_sources UPDATE is restricted to one-way soft deletion (false -> true)'
            USING ERRCODE = '55000';
    END IF;

    RETURN NEW;
END;
$$;
"""

_GUARD_KB_DOCUMENT_REVISION_CHANGE_SQL = f"""
CREATE OR REPLACE FUNCTION public.guard_kb_document_revision_change()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
AS $$
DECLARE
    v_tenant_id uuid;
    v_lock_classid oid;
    v_lock_objid oid;
    v_source_type varchar(32);
    v_source_deleted boolean;
    v_receipt jsonb;
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        RAISE EXCEPTION '% operation is prohibited on append-only table kb_document_revisions', TG_OP
            USING ERRCODE = '55000';
    END IF;

    v_tenant_id := NEW.tenant_id;
{_LOCK_CHECK_PLPGSQL}
    SELECT s.source_type, s.is_deleted
      INTO v_source_type, v_source_deleted
      FROM public.kb_sources s
     WHERE s.tenant_id = NEW.tenant_id
       AND s.source_id = NEW.source_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Parent kb_sources row not found for tenant in kb_document_revisions'
            USING ERRCODE = '55000';
    END IF;

    IF v_source_deleted THEN
        RAISE EXCEPTION 'Cannot insert document revision for soft-deleted kb_sources row'
            USING ERRCODE = '55000';
    END IF;

    BEGIN
        PERFORM pg_catalog.convert_from(NEW.sanitized_content_bytes, 'UTF8');
    EXCEPTION WHEN OTHERS THEN
        RAISE EXCEPTION 'sanitized_content_bytes must be valid UTF-8'
            USING ERRCODE = '55000';
    END;

    BEGIN
        v_receipt := pg_catalog.convert_from(NEW.eligibility_receipt_bytes, 'UTF8')::jsonb;
    EXCEPTION WHEN OTHERS THEN
        RAISE EXCEPTION 'eligibility_receipt_bytes must be valid UTF-8 JSON'
            USING ERRCODE = '55000';
    END;

    IF pg_catalog.jsonb_typeof(v_receipt) <> 'object' THEN
        RAISE EXCEPTION 'eligibility_receipt_bytes must decode to a JSON object'
            USING ERRCODE = '55000';
    END IF;

    IF v_source_type = 'local_incident_postmortem' AND NEW.resolved_at IS NULL THEN
        RAISE EXCEPTION 'local_incident_postmortem document revisions require non-null resolved_at'
            USING ERRCODE = '55000';
    END IF;

    IF v_source_type = 'reviewed_runbook'
       AND (NEW.valid_from IS NULL OR NEW.valid_until IS NULL) THEN
        RAISE EXCEPTION 'reviewed_runbook document revisions require valid_from and valid_until'
            USING ERRCODE = '55000';
    END IF;

    RETURN NEW;
END;
$$;
"""

_GUARD_KB_CHUNK_CHANGE_SQL = f"""
CREATE OR REPLACE FUNCTION public.guard_kb_chunk_change()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
AS $$
DECLARE
    v_tenant_id uuid;
    v_lock_classid oid;
    v_lock_objid oid;
    v_doc_bytes bytea;
    v_doc_tokenizer varchar(128);
    v_source_deleted boolean;
    v_doc_text text;
    v_existing_chunks integer;
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        RAISE EXCEPTION '% operation is prohibited on append-only table kb_chunks', TG_OP
            USING ERRCODE = '55000';
    END IF;

    v_tenant_id := NEW.tenant_id;
{_LOCK_CHECK_PLPGSQL}
    SELECT d.sanitized_content_bytes, d.tokenizer_revision, s.is_deleted
      INTO v_doc_bytes, v_doc_tokenizer, v_source_deleted
      FROM public.kb_document_revisions d
      JOIN public.kb_sources s
        ON s.tenant_id = d.tenant_id
       AND s.source_id = d.source_id
     WHERE d.tenant_id = NEW.tenant_id
       AND d.document_revision_id = NEW.document_revision_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Parent kb_document_revisions row not found for tenant in kb_chunks'
            USING ERRCODE = '55000';
    END IF;

    IF v_source_deleted THEN
        RAISE EXCEPTION 'Cannot insert chunk for soft-deleted kb_sources row'
            USING ERRCODE = '55000';
    END IF;

    IF NEW.tokenizer_revision IS DISTINCT FROM v_doc_tokenizer THEN
        RAISE EXCEPTION 'kb_chunks.tokenizer_revision must match parent document revision'
            USING ERRCODE = '55000';
    END IF;

    v_doc_text := pg_catalog.convert_from(v_doc_bytes, 'UTF8');
    IF NEW.char_end > pg_catalog.char_length(v_doc_text) THEN
        RAISE EXCEPTION 'kb_chunks char_end exceeds parent document codepoint length'
            USING ERRCODE = '55000';
    END IF;

    IF pg_catalog.substr(v_doc_text, NEW.char_start + 1, NEW.char_end - NEW.char_start)
       IS DISTINCT FROM NEW.chunk_text THEN
        RAISE EXCEPTION 'kb_chunks.chunk_text does not match exact parent codepoint slice'
            USING ERRCODE = '55000';
    END IF;

    SELECT pg_catalog.count(*)::integer
      INTO v_existing_chunks
      FROM public.kb_chunks c
     WHERE c.tenant_id = NEW.tenant_id
       AND c.document_revision_id = NEW.document_revision_id
       AND c.chunk_policy_fingerprint = NEW.chunk_policy_fingerprint;

    IF v_existing_chunks >= 512 THEN
        RAISE EXCEPTION 'kb_chunks exceeds maximum 512 chunks per document revision and policy'
            USING ERRCODE = '55000';
    END IF;

    RETURN NEW;
END;
$$;
"""

_GUARD_KB_GENERATION_CHANGE_SQL = f"""
CREATE OR REPLACE FUNCTION public.guard_kb_generation_change()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
AS $$
DECLARE
    v_tenant_id uuid;
    v_lock_classid oid;
    v_lock_objid oid;
    v_now timestamptz;
    v_max_epoch numeric;
    v_high_water numeric;
    v_doc_count integer;
    v_distinct_sources integer;
    v_chunk_count integer;
    v_covered_docs integer;
    v_doc_bytes bigint;
    v_chunk_bytes bigint;
    v_bad_order boolean;
    v_eligibility jsonb;
    v_receipt jsonb;
    v_receipt_keys text[];
    v_expected_chunk_ids_sha text;
    v_member_ids uuid[];
    v_active_doc_count integer;
    v_exp_rev text;
    v_exp_tok text;
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'DELETE operation is prohibited on kb_corpus_generations'
            USING ERRCODE = '55000';
    END IF;

    IF TG_OP = 'INSERT' THEN
        v_tenant_id := NEW.tenant_id;
    ELSE
        v_tenant_id := OLD.tenant_id;
    END IF;
{_LOCK_CHECK_PLPGSQL}
    v_now := pg_catalog.clock_timestamp();

    IF TG_OP = 'INSERT' THEN
        IF NEW.state IS DISTINCT FROM 'STAGING'
           OR NEW.state_revision IS DISTINCT FROM 0
           OR NEW.attempt_count IS DISTINCT FROM 1
           OR NEW.verified_at IS NOT NULL
           OR NEW.activated_at IS NOT NULL
           OR NEW.failed_at IS NOT NULL THEN
            RAISE EXCEPTION 'Genesis kb_corpus_generations row must start in STAGING at state_revision=0, attempt_count=1'
                USING ERRCODE = '55000';
        END IF;

        SELECT COALESCE(MAX(g.activation_epoch), 0)
          INTO v_max_epoch
          FROM public.kb_corpus_generations g
         WHERE g.tenant_id = NEW.tenant_id;

        IF NEW.activation_epoch IS DISTINCT FROM (v_max_epoch + 1) THEN
            RAISE EXCEPTION 'kb_corpus_generations.activation_epoch must equal MAX(epoch)+1 (% expected, % provided)',
                (v_max_epoch + 1), NEW.activation_epoch
                USING ERRCODE = '55000';
        END IF;

        -- Validate canonical 1-D sorted duplicate-free non-null UUID arrays
        IF pg_catalog.cardinality(NEW.eligible_document_revision_ids) = 0 THEN
            IF pg_catalog.array_ndims(NEW.eligible_document_revision_ids) IS NOT NULL THEN
                RAISE EXCEPTION 'Empty eligible_document_revision_ids must be canonical empty array'
                    USING ERRCODE = '55000';
            END IF;
        ELSE
            IF pg_catalog.array_ndims(NEW.eligible_document_revision_ids) <> 1
               OR pg_catalog.array_lower(NEW.eligible_document_revision_ids, 1) <> 1 THEN
                RAISE EXCEPTION 'eligible_document_revision_ids must be 1-D with lower bound 1'
                    USING ERRCODE = '55000';
            END IF;
            WITH elems AS (
                SELECT u.val, u.ord,
                       LAG(u.val) OVER (ORDER BY u.ord) AS prev_val
                  FROM pg_catalog.unnest(NEW.eligible_document_revision_ids) WITH ORDINALITY AS u(val, ord)
            )
            SELECT EXISTS (
                SELECT 1
                  FROM elems
                 WHERE val IS NULL
                    OR (prev_val IS NOT NULL AND prev_val::text >= val::text)
            ) INTO v_bad_order;
            IF v_bad_order THEN
                RAISE EXCEPTION 'eligible_document_revision_ids must contain non-null strictly sorted unique UUIDs'
                    USING ERRCODE = '55000';
            END IF;
        END IF;

        IF pg_catalog.cardinality(NEW.eligible_chunk_ids) = 0 THEN
            IF pg_catalog.array_ndims(NEW.eligible_chunk_ids) IS NOT NULL THEN
                RAISE EXCEPTION 'Empty eligible_chunk_ids must be canonical empty array'
                    USING ERRCODE = '55000';
            END IF;
        ELSE
            IF pg_catalog.array_ndims(NEW.eligible_chunk_ids) <> 1
               OR pg_catalog.array_lower(NEW.eligible_chunk_ids, 1) <> 1 THEN
                RAISE EXCEPTION 'eligible_chunk_ids must be 1-D with lower bound 1'
                    USING ERRCODE = '55000';
            END IF;
            WITH elems AS (
                SELECT u.val, u.ord,
                       LAG(u.val) OVER (ORDER BY u.ord) AS prev_val
                  FROM pg_catalog.unnest(NEW.eligible_chunk_ids) WITH ORDINALITY AS u(val, ord)
            )
            SELECT EXISTS (
                SELECT 1
                  FROM elems
                 WHERE val IS NULL
                    OR (prev_val IS NOT NULL AND prev_val::text >= val::text)
            ) INTO v_bad_order;
            IF v_bad_order THEN
                RAISE EXCEPTION 'eligible_chunk_ids must contain non-null strictly sorted unique UUIDs'
                    USING ERRCODE = '55000';
            END IF;
        END IF;

        BEGIN
            v_eligibility := pg_catalog.convert_from(NEW.eligibility_receipt_bytes, 'UTF8')::jsonb;
        EXCEPTION WHEN OTHERS THEN
            RAISE EXCEPTION 'kb_corpus_generations.eligibility_receipt_bytes must be valid UTF-8 JSON'
                USING ERRCODE = '55000';
        END;
        IF pg_catalog.jsonb_typeof(v_eligibility) <> 'object' THEN
            RAISE EXCEPTION 'kb_corpus_generations.eligibility_receipt_bytes must decode to a JSON object'
                USING ERRCODE = '55000';
        END IF;

        IF pg_catalog.cardinality(NEW.eligible_document_revision_ids) > 0 THEN
            SELECT pg_catalog.count(*)::integer,
                   pg_catalog.count(DISTINCT d.source_id)::integer,
                   COALESCE(SUM(d.byte_length), 0)::bigint
              INTO v_doc_count, v_distinct_sources, v_doc_bytes
              FROM public.kb_document_revisions d
              JOIN public.kb_sources s
                ON s.tenant_id = d.tenant_id
               AND s.source_id = d.source_id
             WHERE d.tenant_id = NEW.tenant_id
               AND d.document_revision_id = ANY(NEW.eligible_document_revision_ids)
               AND s.is_deleted = FALSE
               AND d.knowledge_policy_fingerprint = NEW.knowledge_policy_fingerprint
               AND d.tokenizer_revision = NEW.tokenizer_revision
               AND d.available_at <= NEW.eligibility_cutoff;

            IF v_doc_count <> pg_catalog.cardinality(NEW.eligible_document_revision_ids) THEN
                RAISE EXCEPTION 'All eligible_document_revision_ids must resolve to active same-tenant eligible document revisions'
                    USING ERRCODE = '55000';
            END IF;

            IF v_distinct_sources <> v_doc_count THEN
                RAISE EXCEPTION 'Generation manifest permits at most one document revision per source'
                    USING ERRCODE = '55000';
            END IF;

            SELECT pg_catalog.count(*)::integer,
                   pg_catalog.count(DISTINCT c.document_revision_id)::integer,
                   COALESCE(SUM(pg_catalog.octet_length(c.chunk_text)), 0)::bigint
              INTO v_chunk_count, v_covered_docs, v_chunk_bytes
              FROM public.kb_chunks c
             WHERE c.tenant_id = NEW.tenant_id
               AND c.chunk_id = ANY(NEW.eligible_chunk_ids)
               AND c.document_revision_id = ANY(NEW.eligible_document_revision_ids)
               AND c.chunk_policy_fingerprint = NEW.chunk_policy_fingerprint
               AND c.tokenizer_revision = NEW.tokenizer_revision
               AND c.embedding_revision = NEW.embedding_revision;

            IF v_chunk_count <> pg_catalog.cardinality(NEW.eligible_chunk_ids) THEN
                RAISE EXCEPTION 'All eligible_chunk_ids must resolve to same-tenant chunks within eligible document revisions and policy pins'
                    USING ERRCODE = '55000';
            END IF;

            IF v_covered_docs <> v_doc_count THEN
                RAISE EXCEPTION 'Every selected document revision in a non-empty generation must have at least one eligible chunk'
                    USING ERRCODE = '55000';
            END IF;

            IF v_doc_bytes <> NEW.corpus_document_bytes OR v_chunk_bytes <> NEW.corpus_chunk_bytes THEN
                RAISE EXCEPTION 'corpus_document_bytes and corpus_chunk_bytes must match authoritative PostgreSQL totals'
                    USING ERRCODE = '55000';
            END IF;
        END IF;

        RETURN NEW;
    END IF;

    -- UPDATE: enforce 23 immutable columns
    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.corpus_generation_id IS DISTINCT FROM OLD.corpus_generation_id
       OR NEW.ingestion_job_id IS DISTINCT FROM OLD.ingestion_job_id
       OR NEW.schema_version IS DISTINCT FROM OLD.schema_version
       OR NEW.activation_epoch IS DISTINCT FROM OLD.activation_epoch
       OR NEW.eligible_document_revision_ids IS DISTINCT FROM OLD.eligible_document_revision_ids
       OR NEW.eligible_chunk_ids IS DISTINCT FROM OLD.eligible_chunk_ids
       OR NEW.eligible_chunk_count IS DISTINCT FROM OLD.eligible_chunk_count
       OR NEW.corpus_document_bytes IS DISTINCT FROM OLD.corpus_document_bytes
       OR NEW.corpus_chunk_bytes IS DISTINCT FROM OLD.corpus_chunk_bytes
       OR NEW.knowledge_policy_fingerprint IS DISTINCT FROM OLD.knowledge_policy_fingerprint
       OR NEW.chunk_policy_fingerprint IS DISTINCT FROM OLD.chunk_policy_fingerprint
       OR NEW.tokenizer_revision IS DISTINCT FROM OLD.tokenizer_revision
       OR NEW.embedding_model_id IS DISTINCT FROM OLD.embedding_model_id
       OR NEW.embedding_revision IS DISTINCT FROM OLD.embedding_revision
       OR NEW.embedding_artifact_sha256 IS DISTINCT FROM OLD.embedding_artifact_sha256
       OR NEW.embedding_dimension IS DISTINCT FROM OLD.embedding_dimension
       OR NEW.index_config_fingerprint IS DISTINCT FROM OLD.index_config_fingerprint
       OR NEW.corpus_manifest_fingerprint IS DISTINCT FROM OLD.corpus_manifest_fingerprint
       OR NEW.eligibility_cutoff IS DISTINCT FROM OLD.eligibility_cutoff
       OR NEW.eligibility_receipt_bytes IS DISTINCT FROM OLD.eligibility_receipt_bytes
       OR NEW.eligibility_receipt_sha256 IS DISTINCT FROM OLD.eligibility_receipt_sha256
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'Immutable columns on kb_corpus_generations cannot be modified'
            USING ERRCODE = '55000';
    END IF;

    IF OLD.state IN ('FAILED', 'RETIRED') THEN
        RAISE EXCEPTION 'Terminal kb_corpus_generations state % cannot transition', OLD.state
            USING ERRCODE = '55000';
    END IF;

    IF NEW.state_revision IS DISTINCT FROM (OLD.state_revision + 1) THEN
        RAISE EXCEPTION 'kb_corpus_generations.state_revision must increment by exactly 1'
            USING ERRCODE = '55000';
    END IF;

    IF NEW.updated_at < OLD.updated_at THEN
        RAISE EXCEPTION 'kb_corpus_generations.updated_at cannot regress'
            USING ERRCODE = '55000';
    END IF;

    -- Enforce transaction-local CAS expectation GUCs
    v_exp_rev := NULLIF(pg_catalog.current_setting('app.kb_expected_state_revision', true), '');
    IF v_exp_rev IS NULL OR v_exp_rev IS DISTINCT FROM OLD.state_revision::text THEN
        RAISE EXCEPTION 'Missing or mismatched app.kb_expected_state_revision CAS fence'
            USING ERRCODE = '55000';
    END IF;

    IF OLD.state IN ('STAGING', 'VERIFYING') THEN
        v_exp_tok := NULLIF(pg_catalog.current_setting('app.kb_expected_claim_token', true), '');
        IF v_exp_tok IS NULL OR v_exp_tok IS DISTINCT FROM OLD.claim_token::text THEN
            RAISE EXCEPTION 'Missing or mismatched app.kb_expected_claim_token CAS fence'
                USING ERRCODE = '55000';
        END IF;
    END IF;

    -- State transition guards
    IF OLD.state = 'STAGING' AND NEW.state = 'STAGING' THEN
        -- RECLAIM_STAGING
        IF v_now < OLD.claim_expires_at THEN
            RAISE EXCEPTION 'Cannot reclaim unexpired STAGING generation claim'
                USING ERRCODE = '55000';
        END IF;
        IF OLD.attempt_count >= 3 OR NEW.attempt_count IS DISTINCT FROM (OLD.attempt_count + 1) THEN
            RAISE EXCEPTION 'RECLAIM_STAGING requires attempt_count < 3 and exact +1 increment'
                USING ERRCODE = '55000';
        END IF;
        IF NEW.claim_token IS NOT DISTINCT FROM OLD.claim_token OR NEW.claimed_at < OLD.claimed_at THEN
            RAISE EXCEPTION 'RECLAIM_STAGING requires fresh claim_token and non-regressing claimed_at'
                USING ERRCODE = '55000';
        END IF;
        RETURN NEW;

    ELSIF OLD.state = 'STAGING' AND NEW.state = 'VERIFYING' THEN
        -- VERIFY_INITIAL
        IF v_now >= OLD.claim_expires_at THEN
            RAISE EXCEPTION 'Expired STAGING claim cannot transition to VERIFYING'
                USING ERRCODE = '55000';
        END IF;
        IF NEW.attempt_count IS DISTINCT FROM OLD.attempt_count
           OR NEW.claim_token IS DISTINCT FROM OLD.claim_token
           OR NEW.claimed_by IS DISTINCT FROM OLD.claimed_by
           OR NEW.claimed_at IS DISTINCT FROM OLD.claimed_at
           OR NEW.claim_expires_at IS DISTINCT FROM OLD.claim_expires_at THEN
            RAISE EXCEPTION 'VERIFY_INITIAL cannot mutate active claim ownership fields'
                USING ERRCODE = '55000';
        END IF;
        IF NEW.verified_at IS NULL
           OR NEW.verified_at < OLD.claimed_at
           OR NEW.verified_at >= OLD.claim_expires_at THEN
            RAISE EXCEPTION 'VERIFY_INITIAL requires complete proof tuple with verified_at within live claim window'
                USING ERRCODE = '55000';
        END IF;

    ELSIF OLD.state = 'VERIFYING' AND NEW.state = 'VERIFYING' THEN
        IF NEW.attempt_count = OLD.attempt_count + 1 THEN
            -- RECLAIM_VERIFYING
            IF v_now < OLD.claim_expires_at OR OLD.attempt_count >= 3 THEN
                RAISE EXCEPTION 'RECLAIM_VERIFYING requires expired claim and attempt_count < 3'
                    USING ERRCODE = '55000';
            END IF;
            IF NEW.claim_token IS NOT DISTINCT FROM OLD.claim_token OR NEW.claimed_at < OLD.claimed_at THEN
                RAISE EXCEPTION 'RECLAIM_VERIFYING requires fresh claim_token and non-regressing claimed_at'
                    USING ERRCODE = '55000';
            END IF;
            IF NEW.verified_at IS NOT NULL THEN
                RAISE EXCEPTION 'RECLAIM_VERIFYING must atomically clear prior verification proof tuple'
                    USING ERRCODE = '55000';
            END IF;
            RETURN NEW;
        ELSIF NEW.attempt_count = OLD.attempt_count THEN
            -- VERIFY_REFRESH (only when proof tuple was cleared by reclaim)
            IF OLD.verified_at IS NOT NULL OR NEW.verified_at IS NULL THEN
                RAISE EXCEPTION 'VERIFY_REFRESH is only valid from NULL proof tuple to populated proof tuple'
                    USING ERRCODE = '55000';
            END IF;
            IF v_now >= OLD.claim_expires_at THEN
                RAISE EXCEPTION 'Expired VERIFYING claim cannot perform VERIFY_REFRESH'
                    USING ERRCODE = '55000';
            END IF;
            IF NEW.claim_token IS DISTINCT FROM OLD.claim_token
               OR NEW.claimed_by IS DISTINCT FROM OLD.claimed_by
               OR NEW.claimed_at IS DISTINCT FROM OLD.claimed_at
               OR NEW.claim_expires_at IS DISTINCT FROM OLD.claim_expires_at THEN
                RAISE EXCEPTION 'VERIFY_REFRESH cannot mutate active claim ownership fields'
                    USING ERRCODE = '55000';
            END IF;
            IF NEW.verified_at < OLD.claimed_at OR NEW.verified_at >= OLD.claim_expires_at THEN
                RAISE EXCEPTION 'VERIFY_REFRESH requires verified_at within live claim window'
                    USING ERRCODE = '55000';
            END IF;
        ELSE
            RAISE EXCEPTION 'Invalid attempt_count change on VERIFYING -> VERIFYING'
                USING ERRCODE = '55000';
        END IF;

    ELSIF OLD.state = 'VERIFYING' AND NEW.state = 'ACTIVE' THEN
        -- ACTIVATE
        IF v_now >= OLD.claim_expires_at THEN
            RAISE EXCEPTION 'Expired VERIFYING claim cannot activate generation'
                USING ERRCODE = '55000';
        END IF;
        IF OLD.verified_at IS NULL
           OR NEW.attempt_count IS DISTINCT FROM OLD.attempt_count
           OR NEW.verified_at IS DISTINCT FROM OLD.verified_at
           OR NEW.verified_chunk_count IS DISTINCT FROM OLD.verified_chunk_count
           OR NEW.verification_receipt_bytes IS DISTINCT FROM OLD.verification_receipt_bytes
           OR NEW.verification_receipt_sha256 IS DISTINCT FROM OLD.verification_receipt_sha256 THEN
            RAISE EXCEPTION 'ACTIVATE requires existing immutable verification proof tuple'
                USING ERRCODE = '55000';
        END IF;

        -- High-water check across ALL historically activated generations (including RETIRED)
        SELECT COALESCE(MAX(g.activation_epoch), 0)
          INTO v_high_water
          FROM public.kb_corpus_generations g
         WHERE g.tenant_id = OLD.tenant_id
           AND g.activated_at IS NOT NULL;

        IF OLD.activation_epoch <= v_high_water THEN
            RAISE EXCEPTION 'Candidate activation_epoch % does not exceed historical activated high-water %',
                OLD.activation_epoch, v_high_water
                USING ERRCODE = '55000';
        END IF;

        -- Verify all selected sources remain non-deleted at activation
        IF pg_catalog.cardinality(OLD.eligible_document_revision_ids) > 0 THEN
            SELECT pg_catalog.count(*)::integer
              INTO v_active_doc_count
              FROM public.kb_document_revisions d
              JOIN public.kb_sources s
                ON s.tenant_id = d.tenant_id
               AND s.source_id = d.source_id
             WHERE d.tenant_id = OLD.tenant_id
               AND d.document_revision_id = ANY(OLD.eligible_document_revision_ids)
               AND s.is_deleted = FALSE;

            IF v_active_doc_count <> pg_catalog.cardinality(OLD.eligible_document_revision_ids) THEN
                RAISE EXCEPTION 'Cannot activate generation referencing a soft-deleted source'
                    USING ERRCODE = '55000';
            END IF;
        END IF;

    ELSIF OLD.state IN ('STAGING', 'VERIFYING') AND NEW.state = 'FAILED' THEN
        -- FAIL_LIVE or EXHAUST_EXPIRED
        IF NEW.attempt_count IS DISTINCT FROM OLD.attempt_count THEN
            RAISE EXCEPTION 'FAILED transition cannot change attempt_count'
                USING ERRCODE = '55000';
        END IF;
        IF v_now >= OLD.claim_expires_at THEN
            IF OLD.attempt_count <> 3 OR NEW.failure_code IS DISTINCT FROM 'ATTEMPT_EXHAUSTED' THEN
                RAISE EXCEPTION 'Expired claim failure requires attempt_count=3 and failure_code=ATTEMPT_EXHAUSTED'
                    USING ERRCODE = '55000';
            END IF;
        END IF;
        RETURN NEW;

    ELSIF (OLD.state = 'ACTIVE' AND NEW.state IN ('SUPERSEDED', 'RETIRED'))
       OR (OLD.state = 'SUPERSEDED' AND NEW.state = 'RETIRED') THEN
        -- SUPERSEDE / RETIRE_ACTIVE / RETIRE_SUPERSEDED
        IF NEW.attempt_count IS DISTINCT FROM OLD.attempt_count
           OR NEW.verified_at IS DISTINCT FROM OLD.verified_at
           OR NEW.verified_chunk_count IS DISTINCT FROM OLD.verified_chunk_count
           OR NEW.verification_receipt_bytes IS DISTINCT FROM OLD.verification_receipt_bytes
           OR NEW.verification_receipt_sha256 IS DISTINCT FROM OLD.verification_receipt_sha256
           OR NEW.activated_at IS DISTINCT FROM OLD.activated_at THEN
            RAISE EXCEPTION 'SUPERSEDE/RETIRE must preserve historical attempt, proof, and activated_at fields'
                USING ERRCODE = '55000';
        END IF;
        RETURN NEW;

    ELSE
        RAISE EXCEPTION 'Disallowed kb_corpus_generations transition from % to %', OLD.state, NEW.state
            USING ERRCODE = '55000';
    END IF;

    -- Shared proof & sealed membership check for VERIFY_INITIAL, VERIFY_REFRESH, and ACTIVATE
    SELECT COALESCE(
               pg_catalog.array_agg(gc.chunk_id ORDER BY gc.chunk_id::text),
               ARRAY[]::uuid[]
           )
      INTO v_member_ids
      FROM public.kb_generation_chunks gc
     WHERE gc.tenant_id = OLD.tenant_id
       AND gc.corpus_generation_id = OLD.corpus_generation_id;

    IF v_member_ids IS DISTINCT FROM OLD.eligible_chunk_ids THEN
        RAISE EXCEPTION 'kb_generation_chunks membership does not match pinned eligible_chunk_ids'
            USING ERRCODE = '55000';
    END IF;

    BEGIN
        v_receipt := pg_catalog.convert_from(NEW.verification_receipt_bytes, 'UTF8')::jsonb;
    EXCEPTION WHEN OTHERS THEN
        RAISE EXCEPTION 'verification_receipt_bytes must be valid UTF-8 JSON'
            USING ERRCODE = '55000';
    END;

    IF pg_catalog.jsonb_typeof(v_receipt) <> 'object' THEN
        RAISE EXCEPTION 'verification_receipt_bytes must decode to a JSON object'
            USING ERRCODE = '55000';
    END IF;

    SELECT pg_catalog.array_agg(k ORDER BY k)
      INTO v_receipt_keys
      FROM pg_catalog.jsonb_object_keys(v_receipt) AS k;

    IF v_receipt_keys IS DISTINCT FROM ARRAY[
        'activation_epoch',
        'attempt_count',
        'claim_token',
        'corpus_generation_id',
        'embedding_artifact_sha256',
        'embedding_dimension',
        'embedding_model_id',
        'embedding_revision',
        'index_config_fingerprint',
        'knowledge_policy_fingerprint',
        'manifest_fingerprint',
        'schema_version',
        'tenant_id',
        'verification_evidence_sha256',
        'verified_at_utc',
        'verified_chunk_count',
        'verified_chunk_ids_sha256'
    ]::text[] THEN
        RAISE EXCEPTION 'verification_receipt_bytes keys do not match phase6-kb-verification-receipt/1.0'
            USING ERRCODE = '55000';
    END IF;

    v_expected_chunk_ids_sha := pg_catalog.encode(
        pg_catalog.sha256(
            pg_catalog.convert_to(
                '['
                || COALESCE(
                    (
                        SELECT pg_catalog.string_agg('"' || u.val::text || '"', ',' ORDER BY u.val::text)
                          FROM pg_catalog.unnest(OLD.eligible_chunk_ids) AS u(val)
                    ),
                    ''
                )
                || ']',
                'UTF8'
            )
        ),
        'hex'
    );

    IF pg_catalog.jsonb_typeof(v_receipt->'activation_epoch') <> 'number'
       OR pg_catalog.jsonb_typeof(v_receipt->'attempt_count') <> 'number'
       OR pg_catalog.jsonb_typeof(v_receipt->'embedding_dimension') <> 'number'
       OR pg_catalog.jsonb_typeof(v_receipt->'verified_chunk_count') <> 'number'
       OR v_receipt->>'schema_version' IS DISTINCT FROM 'phase6-kb-verification-receipt/1.0'
       OR v_receipt->>'tenant_id' IS DISTINCT FROM OLD.tenant_id::text
       OR v_receipt->>'corpus_generation_id' IS DISTINCT FROM OLD.corpus_generation_id::text
       OR v_receipt->>'activation_epoch' IS DISTINCT FROM OLD.activation_epoch::text
       OR v_receipt->>'claim_token' IS DISTINCT FROM OLD.claim_token::text
       OR v_receipt->>'attempt_count' IS DISTINCT FROM OLD.attempt_count::text
       OR v_receipt->>'manifest_fingerprint' IS DISTINCT FROM OLD.corpus_manifest_fingerprint
       OR v_receipt->>'knowledge_policy_fingerprint' IS DISTINCT FROM OLD.knowledge_policy_fingerprint
       OR v_receipt->>'embedding_model_id' IS DISTINCT FROM OLD.embedding_model_id
       OR v_receipt->>'embedding_revision' IS DISTINCT FROM OLD.embedding_revision
       OR v_receipt->>'embedding_artifact_sha256' IS DISTINCT FROM OLD.embedding_artifact_sha256
       OR v_receipt->>'embedding_dimension' IS DISTINCT FROM OLD.embedding_dimension::text
       OR v_receipt->>'index_config_fingerprint' IS DISTINCT FROM OLD.index_config_fingerprint
       OR v_receipt->>'verified_chunk_count' IS DISTINCT FROM OLD.eligible_chunk_count::text
       OR v_receipt->>'verified_chunk_ids_sha256' IS DISTINCT FROM v_expected_chunk_ids_sha
       OR (v_receipt->>'verification_evidence_sha256') !~ '^[0-9a-f]{{64}}$' THEN
        RAISE EXCEPTION 'verification_receipt_bytes field bindings do not match generation row'
            USING ERRCODE = '55000';
    END IF;

    RETURN NEW;
END;
$$;
"""

_GUARD_KB_GENERATION_CHUNK_CHANGE_SQL = f"""
CREATE OR REPLACE FUNCTION public.guard_kb_generation_chunk_change()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
AS $$
DECLARE
    v_tenant_id uuid;
    v_lock_classid oid;
    v_lock_objid oid;
    v_gen_state varchar(16);
    v_gen_rev numeric;
    v_gen_tok uuid;
    v_gen_exp timestamptz;
    v_gen_chunks uuid[];
    v_gen_docs uuid[];
    v_exp_rev text;
    v_exp_tok text;
    v_chunk_doc uuid;
    v_source_deleted boolean;
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        RAISE EXCEPTION '% operation is prohibited on append-only table kb_generation_chunks', TG_OP
            USING ERRCODE = '55000';
    END IF;

    v_tenant_id := NEW.tenant_id;
{_LOCK_CHECK_PLPGSQL}
    IF NEW.vector_indexed_at IS NOT NULL THEN
        RAISE EXCEPTION 'kb_generation_chunks.vector_indexed_at must remain NULL in Task 6.4'
            USING ERRCODE = '55000';
    END IF;

    SELECT g.state, g.state_revision, g.claim_token, g.claim_expires_at,
           g.eligible_chunk_ids, g.eligible_document_revision_ids
      INTO v_gen_state, v_gen_rev, v_gen_tok, v_gen_exp, v_gen_chunks, v_gen_docs
      FROM public.kb_corpus_generations g
     WHERE g.tenant_id = NEW.tenant_id
       AND g.corpus_generation_id = NEW.corpus_generation_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Parent kb_corpus_generations row not found for tenant in kb_generation_chunks'
            USING ERRCODE = '55000';
    END IF;

    IF v_gen_state IS DISTINCT FROM 'STAGING' THEN
        RAISE EXCEPTION 'kb_generation_chunks inserts are only permitted while generation is STAGING'
            USING ERRCODE = '55000';
    END IF;

    IF pg_catalog.clock_timestamp() >= v_gen_exp THEN
        RAISE EXCEPTION 'Cannot insert kb_generation_chunks under an expired generation claim'
            USING ERRCODE = '55000';
    END IF;

    v_exp_rev := NULLIF(pg_catalog.current_setting('app.kb_expected_state_revision', true), '');
    v_exp_tok := NULLIF(pg_catalog.current_setting('app.kb_expected_claim_token', true), '');
    IF v_exp_rev IS NULL OR v_exp_rev IS DISTINCT FROM v_gen_rev::text
       OR v_exp_tok IS NULL OR v_exp_tok IS DISTINCT FROM v_gen_tok::text THEN
        RAISE EXCEPTION 'kb_generation_chunks insert requires matching expected claim token and state revision'
            USING ERRCODE = '55000';
    END IF;

    IF NOT (NEW.chunk_id = ANY(v_gen_chunks)) THEN
        RAISE EXCEPTION 'kb_generation_chunks.chunk_id is not in generation eligible_chunk_ids'
            USING ERRCODE = '55000';
    END IF;

    SELECT c.document_revision_id, s.is_deleted
      INTO v_chunk_doc, v_source_deleted
      FROM public.kb_chunks c
      JOIN public.kb_document_revisions d
        ON d.tenant_id = c.tenant_id
       AND d.document_revision_id = c.document_revision_id
      JOIN public.kb_sources s
        ON s.tenant_id = d.tenant_id
       AND s.source_id = d.source_id
     WHERE c.tenant_id = NEW.tenant_id
       AND c.chunk_id = NEW.chunk_id;

    IF NOT FOUND OR v_source_deleted OR NOT (v_chunk_doc = ANY(v_gen_docs)) THEN
        RAISE EXCEPTION 'kb_generation_chunks chunk must belong to an active same-tenant eligible document revision'
            USING ERRCODE = '55000';
    END IF;

    RETURN NEW;
END;
$$;
"""

_GUARD_KB_SUPERSESSION_COMMIT_SQL = """
CREATE OR REPLACE FUNCTION public.guard_kb_supersession_commit()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
AS $$
BEGIN
    IF OLD.state = 'ACTIVE' AND NEW.state = 'SUPERSEDED' THEN
        IF NOT EXISTS (
            SELECT 1
              FROM public.kb_corpus_generations g
             WHERE g.tenant_id = OLD.tenant_id
               AND g.state = 'ACTIVE'
               AND g.activation_epoch > OLD.activation_epoch
        ) THEN
            RAISE EXCEPTION 'Cannot commit supersession of active generation % without a higher-epoch ACTIVE generation',
                OLD.corpus_generation_id
                USING ERRCODE = '55000';
        END IF;
    END IF;
    RETURN NULL;
END;
$$;
"""


def _enable_force_tenant_rls_and_revoke(table_name: str) -> None:
    op.execute(f"ALTER TABLE public.{table_name} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE public.{table_name} FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY pol_{table_name}_tenant ON public.{table_name} "
        f"AS PERMISSIVE FOR ALL TO PUBLIC "
        f"USING ({_TENANT_RLS_PREDICATE}) "
        f"WITH CHECK ({_TENANT_RLS_PREDICATE})"
    )
    op.execute(f"REVOKE ALL ON TABLE public.{table_name} FROM PUBLIC")


def upgrade() -> None:
    # 1. Six KB-owned guard functions (SECURITY INVOKER, VOLATILE, schema-qualified)
    op.execute(_GUARD_KB_SOURCE_CHANGE_SQL)
    op.execute(_GUARD_KB_DOCUMENT_REVISION_CHANGE_SQL)
    op.execute(_GUARD_KB_CHUNK_CHANGE_SQL)
    op.execute(_GUARD_KB_GENERATION_CHANGE_SQL)
    op.execute(_GUARD_KB_GENERATION_CHUNK_CHANGE_SQL)
    op.execute(_GUARD_KB_SUPERSESSION_COMMIT_SQL)

    for fn_name in (
        "guard_kb_source_change",
        "guard_kb_document_revision_change",
        "guard_kb_chunk_change",
        "guard_kb_generation_change",
        "guard_kb_generation_chunk_change",
        "guard_kb_supersession_commit",
    ):
        op.execute(f"REVOKE ALL ON FUNCTION public.{fn_name}() FROM PUBLIC")

    # 2. Table 1: public.kb_sources
    op.create_table(
        "kb_sources",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("source_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "schema_version",
            sa.String(64),
            nullable=False,
            server_default=sa.text("'phase6-knowledge-source/1.0'"),
        ),
        sa.Column("source_type", sa.String(32), nullable=False),
        sa.Column("canonical_source_key", sa.String(128), nullable=False),
        sa.Column("title", sa.String(256), nullable=False),
        sa.Column(
            "is_deleted",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("tenant_id", "source_id", name="pk_kb_sources"),
        sa.UniqueConstraint(
            "tenant_id",
            "source_type",
            "canonical_source_key",
            name="uq_kb_sources_tenant_key",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["public.tenants.id"],
            name="fk_kb_sources_tenant",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        sa.CheckConstraint(
            "schema_version = 'phase6-knowledge-source/1.0'",
            name="ck_kb_sources_schema",
        ),
        sa.CheckConstraint(
            "source_type IN ('local_incident_postmortem','reviewed_runbook','sanitized_operational_note')",
            name="ck_kb_sources_type",
        ),
        sa.CheckConstraint(
            "canonical_source_key ~ '^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$'",
            name="ck_kb_sources_identity",
        ),
        sa.CheckConstraint(
            "char_length(title) BETWEEN 1 AND 256",
            name="ck_kb_sources_title",
        ),
        sa.CheckConstraint(
            "isfinite(created_at) AND isfinite(updated_at) AND created_at <= updated_at",
            name="ck_kb_sources_times",
        ),
        sa.CheckConstraint(
            "(NOT is_deleted AND deleted_at IS NULL) OR (is_deleted AND deleted_at IS NOT NULL AND isfinite(deleted_at) AND created_at <= deleted_at AND deleted_at <= updated_at)",
            name="ck_kb_sources_soft_delete",
        ),
        schema="public",
    )
    _enable_force_tenant_rls_and_revoke("kb_sources")
    op.execute(
        "CREATE TRIGGER trg_kb_sources_guard "
        "BEFORE INSERT OR UPDATE OR DELETE ON public.kb_sources "
        "FOR EACH ROW EXECUTE FUNCTION public.guard_kb_source_change()"
    )

    # 3. Table 2: public.kb_document_revisions
    op.create_table(
        "kb_document_revisions",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "document_revision_id", postgresql.UUID(as_uuid=True), nullable=False
        ),
        sa.Column("source_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "schema_version",
            sa.String(64),
            nullable=False,
            server_default=sa.text("'phase6-knowledge-document-revision/1.0'"),
        ),
        sa.Column("source_revision", sa.String(128), nullable=False),
        sa.Column("content_sha256", sa.String(64), nullable=False),
        sa.Column("raw_source_sha256", sa.String(64), nullable=False),
        sa.Column("redaction_policy_fingerprint", sa.String(64), nullable=False),
        sa.Column("knowledge_policy_fingerprint", sa.String(64), nullable=False),
        sa.Column("byte_length", sa.Integer(), nullable=False),
        sa.Column("sanitized_content_bytes", sa.LargeBinary(), nullable=False),
        sa.Column("tokenizer_revision", sa.String(128), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("available_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("valid_from", sa.DateTime(timezone=True), nullable=True),
        sa.Column("valid_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("eligibility_receipt_bytes", sa.LargeBinary(), nullable=False),
        sa.Column("eligibility_receipt_sha256", sa.String(64), nullable=False),
        sa.PrimaryKeyConstraint(
            "tenant_id", "document_revision_id", name="pk_kb_document_revisions"
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "source_id",
            "source_revision",
            name="uq_kb_doc_rev_source_revision",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["public.tenants.id"],
            name="fk_kb_doc_tenant",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "source_id"],
            ["public.kb_sources.tenant_id", "public.kb_sources.source_id"],
            name="fk_kb_doc_source",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        sa.CheckConstraint(
            "schema_version = 'phase6-knowledge-document-revision/1.0'",
            name="ck_kb_doc_schema",
        ),
        sa.CheckConstraint(
            "source_revision ~ '^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$' AND tokenizer_revision ~ '^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$'",
            name="ck_kb_doc_identifiers",
        ),
        sa.CheckConstraint(
            "content_sha256 ~ '^[0-9a-f]{64}$' AND raw_source_sha256 ~ '^[0-9a-f]{64}$' AND redaction_policy_fingerprint ~ '^[0-9a-f]{64}$' AND knowledge_policy_fingerprint ~ '^[0-9a-f]{64}$' AND eligibility_receipt_sha256 ~ '^[0-9a-f]{64}$'",
            name="ck_kb_doc_hashes",
        ),
        sa.CheckConstraint(
            "byte_length BETWEEN 1 AND 262144 AND byte_length = octet_length(sanitized_content_bytes) AND content_sha256 = encode(pg_catalog.sha256(sanitized_content_bytes),'hex')",
            name="ck_kb_doc_bytes",
        ),
        sa.CheckConstraint(
            "octet_length(eligibility_receipt_bytes) BETWEEN 1 AND 65536 AND eligibility_receipt_sha256 = encode(pg_catalog.sha256(eligibility_receipt_bytes),'hex')",
            name="ck_kb_doc_eligibility",
        ),
        sa.CheckConstraint(
            "isfinite(created_at) AND isfinite(reviewed_at) AND isfinite(available_at) AND created_at <= reviewed_at AND reviewed_at <= available_at",
            name="ck_kb_doc_times",
        ),
        sa.CheckConstraint(
            "resolved_at IS NULL OR (isfinite(resolved_at) AND created_at <= resolved_at AND resolved_at <= available_at)",
            name="ck_kb_doc_resolved",
        ),
        sa.CheckConstraint(
            "(valid_from IS NULL AND valid_until IS NULL) OR (valid_from IS NOT NULL AND valid_until IS NOT NULL AND isfinite(valid_from) AND isfinite(valid_until) AND valid_from <= valid_until)",
            name="ck_kb_doc_validity",
        ),
        schema="public",
    )
    _enable_force_tenant_rls_and_revoke("kb_document_revisions")
    op.execute(
        "CREATE TRIGGER trg_kb_document_revisions_append "
        "BEFORE INSERT OR UPDATE OR DELETE ON public.kb_document_revisions "
        "FOR EACH ROW EXECUTE FUNCTION public.guard_kb_document_revision_change()"
    )

    # 4. Table 3: public.kb_chunks
    op.create_table(
        "kb_chunks",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("chunk_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "document_revision_id", postgresql.UUID(as_uuid=True), nullable=False
        ),
        sa.Column(
            "schema_version",
            sa.String(64),
            nullable=False,
            server_default=sa.text("'phase6-knowledge-chunk/1.0'"),
        ),
        sa.Column("chunk_policy_fingerprint", sa.String(64), nullable=False),
        sa.Column("chunk_index", sa.Integer(), nullable=False),
        sa.Column("char_start", sa.Integer(), nullable=False),
        sa.Column("char_end", sa.Integer(), nullable=False),
        sa.Column("section_path", sa.String(256), nullable=True),
        sa.Column("token_count", sa.Integer(), nullable=False),
        sa.Column("tokenizer_revision", sa.String(128), nullable=False),
        sa.Column("embedding_revision", sa.String(128), nullable=False),
        sa.Column("chunk_text", sa.Text(), nullable=False),
        sa.Column("chunk_text_sha256", sa.String(64), nullable=False),
        sa.PrimaryKeyConstraint("tenant_id", "chunk_id", name="pk_kb_chunks"),
        sa.UniqueConstraint(
            "tenant_id",
            "document_revision_id",
            "chunk_policy_fingerprint",
            "chunk_index",
            name="uq_kb_chunks_doc_policy_idx",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["public.tenants.id"],
            name="fk_kb_chunks_tenant",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "document_revision_id"],
            [
                "public.kb_document_revisions.tenant_id",
                "public.kb_document_revisions.document_revision_id",
            ],
            name="fk_kb_chunks_doc",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        sa.CheckConstraint(
            "schema_version = 'phase6-knowledge-chunk/1.0'",
            name="ck_kb_chunks_schema",
        ),
        sa.CheckConstraint(
            "chunk_policy_fingerprint ~ '^[0-9a-f]{64}$' AND chunk_text_sha256 ~ '^[0-9a-f]{64}$'",
            name="ck_kb_chunks_hashes",
        ),
        sa.CheckConstraint(
            "tokenizer_revision ~ '^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$' AND embedding_revision ~ '^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$'",
            name="ck_kb_chunks_identifiers",
        ),
        sa.CheckConstraint(
            "chunk_index BETWEEN 0 AND 511 AND char_start >= 0 AND char_end <= 262144 AND char_end > char_start AND char_end-char_start = char_length(chunk_text)",
            name="ck_kb_chunks_offsets",
        ),
        sa.CheckConstraint(
            "token_count BETWEEN 1 AND 512 AND char_length(chunk_text) BETWEEN 1 AND 4096 AND octet_length(chunk_text) <= 16384 AND (section_path IS NULL OR char_length(section_path) BETWEEN 1 AND 256)",
            name="ck_kb_chunks_bounds",
        ),
        sa.CheckConstraint(
            "chunk_text_sha256 = encode(pg_catalog.sha256(convert_to(chunk_text,'UTF8')),'hex')",
            name="ck_kb_chunks_digest",
        ),
        schema="public",
    )
    _enable_force_tenant_rls_and_revoke("kb_chunks")
    op.execute(
        "CREATE TRIGGER trg_kb_chunks_append "
        "BEFORE INSERT OR UPDATE OR DELETE ON public.kb_chunks "
        "FOR EACH ROW EXECUTE FUNCTION public.guard_kb_chunk_change()"
    )

    # 5. Table 4: public.kb_corpus_generations
    op.create_table(
        "kb_corpus_generations",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "corpus_generation_id", postgresql.UUID(as_uuid=True), nullable=False
        ),
        sa.Column("ingestion_job_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "schema_version",
            sa.String(64),
            nullable=False,
            server_default=sa.text("'phase6-corpus-generation/1.0'"),
        ),
        sa.Column("activation_epoch", sa.Numeric(), nullable=False),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column(
            "state_revision",
            sa.Numeric(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "eligible_document_revision_ids",
            postgresql.ARRAY(postgresql.UUID(as_uuid=True)),
            nullable=False,
        ),
        sa.Column(
            "eligible_chunk_ids",
            postgresql.ARRAY(postgresql.UUID(as_uuid=True)),
            nullable=False,
        ),
        sa.Column("eligible_chunk_count", sa.Integer(), nullable=False),
        sa.Column("corpus_document_bytes", sa.Integer(), nullable=False),
        sa.Column("corpus_chunk_bytes", sa.Integer(), nullable=False),
        sa.Column("knowledge_policy_fingerprint", sa.String(64), nullable=False),
        sa.Column("chunk_policy_fingerprint", sa.String(64), nullable=False),
        sa.Column("tokenizer_revision", sa.String(128), nullable=False),
        sa.Column("embedding_model_id", sa.String(128), nullable=False),
        sa.Column("embedding_revision", sa.String(128), nullable=False),
        sa.Column("embedding_artifact_sha256", sa.String(64), nullable=False),
        sa.Column("embedding_dimension", sa.Integer(), nullable=False),
        sa.Column("index_config_fingerprint", sa.String(64), nullable=False),
        sa.Column("corpus_manifest_fingerprint", sa.String(64), nullable=False),
        sa.Column("eligibility_cutoff", sa.DateTime(timezone=True), nullable=False),
        sa.Column("eligibility_receipt_bytes", sa.LargeBinary(), nullable=False),
        sa.Column("eligibility_receipt_sha256", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("attempt_count", sa.Integer(), nullable=False),
        sa.Column("claim_token", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("claimed_by", sa.String(128), nullable=True),
        sa.Column("claimed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("claim_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("verified_chunk_count", sa.Integer(), nullable=True),
        sa.Column("verification_receipt_bytes", sa.LargeBinary(), nullable=True),
        sa.Column("verification_receipt_sha256", sa.String(64), nullable=True),
        sa.Column("activated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("failed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("failure_code", sa.String(32), nullable=True),
        sa.PrimaryKeyConstraint(
            "tenant_id", "corpus_generation_id", name="pk_kb_corpus_generations"
        ),
        sa.UniqueConstraint(
            "tenant_id", "activation_epoch", name="uq_kb_corpus_gen_tenant_epoch"
        ),
        sa.UniqueConstraint(
            "tenant_id", "ingestion_job_id", name="uq_kb_corpus_gen_tenant_job"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["public.tenants.id"],
            name="fk_kb_gen_tenant",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        sa.CheckConstraint(
            "schema_version = 'phase6-corpus-generation/1.0'",
            name="ck_kb_gen_schema",
        ),
        sa.CheckConstraint(
            "activation_epoch BETWEEN 1 AND 18446744073709551615 AND scale(activation_epoch)=0",
            name="ck_kb_gen_epoch",
        ),
        sa.CheckConstraint(
            "state_revision BETWEEN 0 AND 18446744073709551615 AND scale(state_revision)=0",
            name="ck_kb_gen_revision",
        ),
        sa.CheckConstraint(
            "state IN ('STAGING','VERIFYING','ACTIVE','SUPERSEDED','FAILED','RETIRED')",
            name="ck_kb_gen_state",
        ),
        sa.CheckConstraint(
            "cardinality(eligible_document_revision_ids) BETWEEN 0 AND 256 AND cardinality(eligible_chunk_ids) BETWEEN 0 AND 4096 AND eligible_chunk_count=cardinality(eligible_chunk_ids) AND (cardinality(eligible_document_revision_ids)=0)=(eligible_chunk_count=0)",
            name="ck_kb_gen_manifest_sizes",
        ),
        sa.CheckConstraint(
            "corpus_document_bytes BETWEEN 0 AND 16777216 AND corpus_chunk_bytes BETWEEN 0 AND 16777216 AND corpus_document_bytes+corpus_chunk_bytes <= 16777216 AND (eligible_chunk_count=0)=(corpus_document_bytes=0) AND (eligible_chunk_count=0)=(corpus_chunk_bytes=0)",
            name="ck_kb_gen_byte_caps",
        ),
        sa.CheckConstraint(
            "knowledge_policy_fingerprint ~ '^[0-9a-f]{64}$' AND chunk_policy_fingerprint ~ '^[0-9a-f]{64}$' AND embedding_artifact_sha256 ~ '^[0-9a-f]{64}$' AND index_config_fingerprint ~ '^[0-9a-f]{64}$' AND corpus_manifest_fingerprint ~ '^[0-9a-f]{64}$' AND eligibility_receipt_sha256 ~ '^[0-9a-f]{64}$'",
            name="ck_kb_gen_hashes",
        ),
        sa.CheckConstraint(
            "octet_length(eligibility_receipt_bytes) BETWEEN 1 AND 65536 AND eligibility_receipt_sha256 = encode(pg_catalog.sha256(eligibility_receipt_bytes),'hex')",
            name="ck_kb_gen_eligibility",
        ),
        sa.CheckConstraint(
            "tokenizer_revision ~ '^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$' AND embedding_model_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$' AND embedding_revision ~ '^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$' AND embedding_dimension=1024 AND embedding_model_id='BAAI/bge-m3'",
            name="ck_kb_gen_pins",
        ),
        sa.CheckConstraint(
            "isfinite(created_at) AND isfinite(updated_at) AND isfinite(eligibility_cutoff) AND eligibility_cutoff <= created_at AND created_at <= updated_at",
            name="ck_kb_gen_times",
        ),
        sa.CheckConstraint(
            "attempt_count BETWEEN 1 AND 3",
            name="ck_kb_gen_attempt",
        ),
        sa.CheckConstraint(
            "((state IN ('STAGING','VERIFYING')) AND claim_token IS NOT NULL AND claimed_by IS NOT NULL AND claimed_at IS NOT NULL AND claim_expires_at IS NOT NULL AND isfinite(claimed_at) AND isfinite(claim_expires_at) AND created_at <= claimed_at AND claim_expires_at >= claimed_at + interval '1 second' AND claim_expires_at <= claimed_at + interval '300 seconds') OR ((state NOT IN ('STAGING','VERIFYING')) AND claim_token IS NULL AND claimed_by IS NULL AND claimed_at IS NULL AND claim_expires_at IS NULL)",
            name="ck_kb_gen_claim",
        ),
        sa.CheckConstraint(
            "claimed_by IS NULL OR claimed_by ~ '^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$'",
            name="ck_kb_gen_owner",
        ),
        sa.CheckConstraint(
            "(verified_at IS NULL AND verified_chunk_count IS NULL AND verification_receipt_bytes IS NULL AND verification_receipt_sha256 IS NULL) OR (verified_at IS NOT NULL AND verified_chunk_count IS NOT NULL AND verification_receipt_bytes IS NOT NULL AND verification_receipt_sha256 IS NOT NULL AND isfinite(verified_at) AND created_at <= verified_at AND verified_at <= updated_at AND verified_chunk_count=eligible_chunk_count AND octet_length(verification_receipt_bytes) BETWEEN 1 AND 65536 AND verification_receipt_sha256 = encode(pg_catalog.sha256(verification_receipt_bytes),'hex'))",
            name="ck_kb_gen_proof_tuple",
        ),
        sa.CheckConstraint(
            "(state IN ('STAGING','FAILED') AND verified_at IS NULL) OR (state='VERIFYING') OR (state IN ('ACTIVE','SUPERSEDED','RETIRED') AND verified_at IS NOT NULL)",
            name="ck_kb_gen_proof_state",
        ),
        sa.CheckConstraint(
            "(state IN ('ACTIVE','SUPERSEDED','RETIRED') AND activated_at IS NOT NULL AND isfinite(activated_at) AND verified_at <= activated_at AND activated_at <= updated_at) OR (state IN ('STAGING','VERIFYING','FAILED') AND activated_at IS NULL)",
            name="ck_kb_gen_activated",
        ),
        sa.CheckConstraint(
            "(state='FAILED' AND failed_at IS NOT NULL AND isfinite(failed_at) AND created_at <= failed_at AND failed_at <= updated_at AND failure_code IS NOT NULL AND failure_code IN ('INDEX_WORK_FAILED','INDEX_PROOF_INVALID','SOURCE_REVOKED','MANIFEST_INVALID','LEASE_EXPIRED','ATTEMPT_EXHAUSTED','CANCELLED')) OR (state<>'FAILED' AND failed_at IS NULL AND failure_code IS NULL)",
            name="ck_kb_gen_failure",
        ),
        schema="public",
    )
    op.create_index(
        "uq_kb_corpus_gen_one_active_per_tenant",
        "kb_corpus_generations",
        ["tenant_id"],
        unique=True,
        schema="public",
        postgresql_where=sa.text("state = 'ACTIVE'"),
    )
    op.create_index(
        "idx_kb_gen_recoverable",
        "kb_corpus_generations",
        ["tenant_id", "claim_expires_at", "activation_epoch"],
        unique=False,
        schema="public",
        postgresql_where=sa.text("state IN ('STAGING','VERIFYING')"),
    )
    op.create_index(
        "idx_kb_gen_activated_epoch",
        "kb_corpus_generations",
        ["tenant_id", "activation_epoch"],
        unique=False,
        schema="public",
        postgresql_where=sa.text("activated_at IS NOT NULL"),
    )
    _enable_force_tenant_rls_and_revoke("kb_corpus_generations")
    op.execute(
        "CREATE TRIGGER trg_kb_corpus_generations_guard "
        "BEFORE INSERT OR UPDATE OR DELETE ON public.kb_corpus_generations "
        "FOR EACH ROW EXECUTE FUNCTION public.guard_kb_generation_change()"
    )
    op.execute(
        "CREATE CONSTRAINT TRIGGER trg_kb_corpus_supersession_commit_guard "
        "AFTER UPDATE OF state ON public.kb_corpus_generations "
        "DEFERRABLE INITIALLY DEFERRED "
        "FOR EACH ROW EXECUTE FUNCTION public.guard_kb_supersession_commit()"
    )

    # 6. Table 5: public.kb_generation_chunks
    op.create_table(
        "kb_generation_chunks",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "corpus_generation_id", postgresql.UUID(as_uuid=True), nullable=False
        ),
        sa.Column("chunk_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("vector_indexed_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint(
            "tenant_id",
            "corpus_generation_id",
            "chunk_id",
            name="pk_kb_generation_chunks",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["public.tenants.id"],
            name="fk_kb_gen_chunks_tenant",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "corpus_generation_id"],
            [
                "public.kb_corpus_generations.tenant_id",
                "public.kb_corpus_generations.corpus_generation_id",
            ],
            name="fk_kb_gen_chunks_generation",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "chunk_id"],
            ["public.kb_chunks.tenant_id", "public.kb_chunks.chunk_id"],
            name="fk_kb_gen_chunks_chunk",
            ondelete="NO ACTION",
            onupdate="NO ACTION",
        ),
        sa.CheckConstraint(
            "isfinite(created_at) AND (vector_indexed_at IS NULL OR (isfinite(vector_indexed_at) AND vector_indexed_at >= created_at))",
            name="ck_kb_gen_chunks_times",
        ),
        schema="public",
    )
    op.create_index(
        "idx_kb_gen_chunks_chunk",
        "kb_generation_chunks",
        ["tenant_id", "chunk_id"],
        unique=False,
        schema="public",
    )
    _enable_force_tenant_rls_and_revoke("kb_generation_chunks")
    op.execute(
        "CREATE TRIGGER trg_kb_generation_chunks_append "
        "BEFORE INSERT OR UPDATE OR DELETE ON public.kb_generation_chunks "
        "FOR EACH ROW EXECUTE FUNCTION public.guard_kb_generation_chunk_change()"
    )


def downgrade() -> None:
    # 1. Drop KB triggers explicitly (no CASCADE)
    op.execute(
        "DROP TRIGGER IF EXISTS trg_kb_generation_chunks_append ON public.kb_generation_chunks"
    )
    op.execute(
        "DROP TRIGGER IF EXISTS trg_kb_corpus_supersession_commit_guard ON public.kb_corpus_generations"
    )
    op.execute(
        "DROP TRIGGER IF EXISTS trg_kb_corpus_generations_guard ON public.kb_corpus_generations"
    )
    op.execute("DROP TRIGGER IF EXISTS trg_kb_chunks_append ON public.kb_chunks")
    op.execute(
        "DROP TRIGGER IF EXISTS trg_kb_document_revisions_append ON public.kb_document_revisions"
    )
    op.execute("DROP TRIGGER IF EXISTS trg_kb_sources_guard ON public.kb_sources")

    # 2. Drop KB tables in strict reverse dependency order (no CASCADE)
    op.drop_table("kb_generation_chunks", schema="public")
    op.drop_table("kb_corpus_generations", schema="public")
    op.drop_table("kb_chunks", schema="public")
    op.drop_table("kb_document_revisions", schema="public")
    op.drop_table("kb_sources", schema="public")

    # 3. Drop KB guard functions after tables (no CASCADE); inherited objects untouched
    op.execute("DROP FUNCTION IF EXISTS public.guard_kb_supersession_commit()")
    op.execute("DROP FUNCTION IF EXISTS public.guard_kb_generation_chunk_change()")
    op.execute("DROP FUNCTION IF EXISTS public.guard_kb_generation_change()")
    op.execute("DROP FUNCTION IF EXISTS public.guard_kb_chunk_change()")
    op.execute("DROP FUNCTION IF EXISTS public.guard_kb_document_revision_change()")
    op.execute("DROP FUNCTION IF EXISTS public.guard_kb_source_change()")
