-- FS-PS04: Unified Digital Identity & Document Vault
-- Migration 007: Final SQL Security & Privilege Audit Hardening
-- Addresses:
--   1. Comprehensive function privilege audit (sync_expired_consents, is_consent_active, trigger functions)
--   2. Explicit revocation of PUBLIC execution from maintenance & trigger functions
--   3. Concurrency-safe request scope mutability validation (FOR SHARE locking against race conditions)
--   4. Granted consent scopes immutability (blocking UPDATE/DELETE on consent_fields and consent_documents)
--   5. Quadruple defense-in-depth relationship verification in verify_consent_authorization
--   6. Input parameter validation hardening in record_access_event

-- ============================================================================
-- 1. MAINTENANCE FUNCTION PRIVILEGE & SEARCH_PATH HARDENING
-- ============================================================================

-- Hardened sync_expired_consents: Fixed search_path, explicit schema qualification,
-- and restricted execution to service_role (preventing DoS/bulk lock abuse via client RPC).
CREATE OR REPLACE FUNCTION public.sync_expired_consents()
RETURNS INTEGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    expired_count INTEGER;
BEGIN
    UPDATE public.consents
    SET status = 'expired', updated_at = NOW()
    WHERE status = 'active'
      AND expires_at IS NOT NULL
      AND expires_at <= NOW();
    GET DIAGNOSTICS expired_count = ROW_COUNT;
    RETURN expired_count;
END;
$$;

REVOKE ALL ON FUNCTION public.sync_expired_consents() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.sync_expired_consents() FROM anon;
REVOKE ALL ON FUNCTION public.sync_expired_consents() FROM authenticated;
GRANT EXECUTE ON FUNCTION public.sync_expired_consents() TO service_role;


-- Hardened is_consent_active: Fixed search_path
CREATE OR REPLACE FUNCTION public.is_consent_active(consent_row public.consents)
RETURNS BOOLEAN
LANGUAGE plpgsql
IMMUTABLE
SET search_path = pg_catalog, public
AS $$
BEGIN
    RETURN (
        consent_row.status = 'active'
        AND consent_row.revoked_at IS NULL
        AND (consent_row.expires_at IS NULL OR consent_row.expires_at > NOW())
    );
END;
$$;

REVOKE ALL ON FUNCTION public.is_consent_active(public.consents) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.is_consent_active(public.consents) FROM anon;
GRANT EXECUTE ON FUNCTION public.is_consent_active(public.consents) TO authenticated, service_role;


-- ============================================================================
-- 2. TRIGGER FUNCTIONS PRIVILEGE HARDENING (REVOKE DIRECT RPC EXPOSURE)
-- ============================================================================

-- In PostgreSQL, trigger functions return trigger and are executed within trigger context.
-- Explicitly revoking execution from PUBLIC and client roles prevents direct expression invocation.
REVOKE ALL ON FUNCTION public.update_updated_at_column() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.prevent_access_logs_mutation() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.validate_consent_request_lifecycle() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.validate_consent_lifecycle() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.validate_consent_field_scope() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.validate_consent_document_scope() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.validate_document_integrity() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.validate_consent_request_scope_mutability() FROM PUBLIC, anon, authenticated;


-- ============================================================================
-- 3. CONCURRENCY-SAFE REQUEST SCOPE MUTABILITY (RACE-CONDITION DEFENSE)
-- ============================================================================

-- Acquires a row-level SHARE lock on the parent consent_request to ensure that concurrent
-- approval transactions cannot change the request status to 'granted' while scope rows
-- are being modified.
CREATE OR REPLACE FUNCTION public.validate_consent_request_scope_mutability()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_req_id UUID;
    v_req_status TEXT;
BEGIN
    v_req_id := COALESCE(NEW.request_id, OLD.request_id);

    -- FOR SHARE lock prevents concurrent updates to consent_request status during scope insertion/deletion
    SELECT status INTO v_req_status
    FROM public.consent_requests
    WHERE id = v_req_id
    FOR SHARE;

    IF v_req_status IS NULL THEN
        RAISE EXCEPTION 'Referenced consent request % does not exist.', v_req_id;
    END IF;

    IF v_req_status <> 'pending' THEN
        RAISE EXCEPTION 'Request scope is immutable for consent request % in terminal status "%". Scope modifications are only allowed while request is "pending".', v_req_id, v_req_status;
    END IF;

    RETURN COALESCE(NEW, OLD);
END;
$$;


-- ============================================================================
-- 4. GRANTED CONSENT SCOPES IMMUTABILITY (CONSENT_FIELDS & CONSENT_DOCUMENTS)
-- ============================================================================

-- Function to prevent modification or deletion of granted consent scopes.
-- Once granted, consent scopes represent an authoritative historical record.
CREATE OR REPLACE FUNCTION public.validate_consent_scope_immutability()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION 'Granted consent scopes (consent_fields and consent_documents) are strictly immutable and cannot be updated or deleted.';
END;
$$;

DROP TRIGGER IF EXISTS trg_prevent_consent_fields_mutation ON public.consent_fields;
CREATE TRIGGER trg_prevent_consent_fields_mutation
    BEFORE UPDATE OR DELETE ON public.consent_fields
    FOR EACH ROW
    EXECUTE FUNCTION public.validate_consent_scope_immutability();

DROP TRIGGER IF EXISTS trg_prevent_consent_documents_mutation ON public.consent_documents;
CREATE TRIGGER trg_prevent_consent_documents_mutation
    BEFORE UPDATE OR DELETE ON public.consent_documents
    FOR EACH ROW
    EXECUTE FUNCTION public.validate_consent_scope_immutability();

REVOKE ALL ON FUNCTION public.validate_consent_scope_immutability() FROM PUBLIC, anon, authenticated;


-- ============================================================================
-- 5. AUTHORIZATION EVALUATOR QUADRUPLE DEFENSE-IN-DEPTH
-- ============================================================================

CREATE OR REPLACE FUNCTION public.verify_consent_authorization(
    p_consent_id UUID,
    p_recipient_id TEXT,
    p_resource_type TEXT, -- 'profile_field' or 'document'
    p_resource_key TEXT   -- field key name (e.g., 'full_name') or document UUID string
) RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
STABLE
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_consent public.consents%ROWTYPE;
    v_request public.consent_requests%ROWTYPE;
    v_doc_uuid UUID;
BEGIN
    -- 1. Validate resource type parameter
    IF p_resource_type NOT IN ('profile_field', 'document') THEN
        RETURN FALSE;
    END IF;

    -- 2. Validate input parameters are non-empty
    IF p_consent_id IS NULL OR p_recipient_id IS NULL OR btrim(p_recipient_id) = '' OR p_resource_key IS NULL OR btrim(p_resource_key) = '' THEN
        RETURN FALSE;
    END IF;

    -- 3. Fetch consent record
    SELECT * INTO v_consent FROM public.consents WHERE id = p_consent_id;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;

    -- 4. Validate recipient context match
    IF v_consent.recipient_id <> p_recipient_id THEN
        RETURN FALSE;
    END IF;

    -- 5. Validate active status and revocation state
    IF v_consent.status <> 'active' OR v_consent.revoked_at IS NOT NULL THEN
        RETURN FALSE;
    END IF;

    -- 6. Validate expiration state dynamically against current timestamp
    IF v_consent.expires_at IS NOT NULL AND v_consent.expires_at <= NOW() THEN
        RETURN FALSE;
    END IF;

    -- 7. Defense-in-depth: Validate complete quadruple relationship against consent_requests
    SELECT * INTO v_request
    FROM public.consent_requests
    WHERE id = v_consent.consent_request_id
      AND owner_id = v_consent.owner_id
      AND application_id = v_consent.application_id
      AND recipient_id = v_consent.recipient_id;

    IF NOT FOUND OR v_request.status <> 'granted' THEN
        RETURN FALSE;
    END IF;

    -- 8. Validate requested scope
    IF p_resource_type = 'profile_field' THEN
        RETURN EXISTS (
            SELECT 1 FROM public.consent_fields
            WHERE consent_id = p_consent_id AND field_key = p_resource_key
        );
    ELSIF p_resource_type = 'document' THEN
        -- Safe UUID validation: regex match prevents fatal text-to-uuid casting errors
        IF NOT (p_resource_key ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') THEN
            RETURN FALSE;
        END IF;
        v_doc_uuid := p_resource_key::uuid;

        RETURN EXISTS (
            SELECT 1
            FROM public.consent_documents cd
            JOIN public.documents d ON d.id = cd.document_id
            WHERE cd.consent_id = p_consent_id
              AND cd.document_id = v_doc_uuid
              AND d.owner_id = v_consent.owner_id
              AND d.status = 'active'
        );
    END IF;

    RETURN FALSE;
END;
$$;

REVOKE ALL ON FUNCTION public.verify_consent_authorization(UUID, TEXT, TEXT, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.verify_consent_authorization(UUID, TEXT, TEXT, TEXT) FROM anon;
REVOKE ALL ON FUNCTION public.verify_consent_authorization(UUID, TEXT, TEXT, TEXT) FROM authenticated;
GRANT EXECUTE ON FUNCTION public.verify_consent_authorization(UUID, TEXT, TEXT, TEXT) TO service_role;


-- ============================================================================
-- 6. AUDIT EVENT INPUT VALIDATION HARDENING
-- ============================================================================

CREATE OR REPLACE FUNCTION public.record_access_event(
    p_owner_id UUID,
    p_recipient_id TEXT,
    p_application_id UUID DEFAULT NULL,
    p_consent_id UUID DEFAULT NULL,
    p_event_type TEXT DEFAULT 'consent_requested',
    p_resource_type TEXT DEFAULT NULL,
    p_resource_id TEXT DEFAULT NULL,
    p_outcome TEXT DEFAULT 'success',
    p_reason TEXT DEFAULT NULL
) RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_log_id UUID;
    v_caller_role TEXT := auth.role();
    v_caller_uid UUID := auth.uid();
    v_consent_owner UUID;
BEGIN
    -- Validate mandatory parameters
    IF p_owner_id IS NULL THEN
        RAISE EXCEPTION 'owner_id is mandatory for audit event recording.';
    END IF;

    IF p_recipient_id IS NULL OR btrim(p_recipient_id) = '' THEN
        RAISE EXCEPTION 'recipient_id cannot be blank.';
    END IF;

    -- Strict validation when invoked by an authenticated client
    IF v_caller_role = 'authenticated' THEN
        -- Owner must match the authenticated caller
        IF p_owner_id <> v_caller_uid THEN
            RAISE EXCEPTION 'Security violation: Authenticated users can only record events for their own identity.';
        END IF;

        -- Strict allowlist of client-recordable event types (lifecycle only)
        IF p_event_type NOT IN ('consent_requested', 'consent_granted', 'consent_denied', 'consent_revoked') THEN
            RAISE EXCEPTION 'Security violation: Event type "%" is privileged and restricted to backend service authorization.', p_event_type;
        END IF;

        -- Strict allowlist of client outcomes
        IF p_outcome NOT IN ('success', 'failure') THEN
            RAISE EXCEPTION 'Security violation: Client outcome must be "success" or "failure". Privileged outcomes are reserved for backend evaluations.';
        END IF;

        -- If consent_id is specified by client, verify it belongs to the caller
        IF p_consent_id IS NOT NULL THEN
            SELECT owner_id INTO v_consent_owner FROM public.consents WHERE id = p_consent_id;
            IF v_consent_owner IS NULL OR v_consent_owner <> v_caller_uid THEN
                RAISE EXCEPTION 'Security violation: Referenced consent does not belong to the authenticated user.';
            END IF;
        END IF;

        -- If application_id is specified by client, verify it references a valid enabled application
        IF p_application_id IS NOT NULL THEN
            IF NOT EXISTS (SELECT 1 FROM public.applications WHERE id = p_application_id AND enabled = TRUE) THEN
                RAISE EXCEPTION 'Security violation: Referenced application does not exist or is disabled.';
            END IF;
        END IF;
    END IF;

    -- Validate outcome constraint for all callers
    IF p_outcome NOT IN ('success', 'failure', 'allowed', 'denied') THEN
        RAISE EXCEPTION 'Invalid outcome "%". Must be success, failure, allowed, or denied.', p_outcome;
    END IF;

    INSERT INTO public.access_logs (
        owner_id,
        recipient_id,
        application_id,
        consent_id,
        event_type,
        resource_type,
        resource_id,
        outcome,
        reason,
        created_at
    ) VALUES (
        p_owner_id,
        p_recipient_id,
        p_application_id,
        p_consent_id,
        p_event_type,
        p_resource_type,
        p_resource_id,
        p_outcome,
        p_reason,
        NOW()
    ) RETURNING id INTO v_log_id;

    RETURN v_log_id;
END;
$$;

REVOKE ALL ON FUNCTION public.record_access_event(UUID, TEXT, UUID, UUID, TEXT, TEXT, TEXT, TEXT, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.record_access_event(UUID, TEXT, UUID, UUID, TEXT, TEXT, TEXT, TEXT, TEXT) FROM anon;
GRANT EXECUTE ON FUNCTION public.record_access_event(UUID, TEXT, UUID, UUID, TEXT, TEXT, TEXT, TEXT, TEXT) TO authenticated, service_role;
