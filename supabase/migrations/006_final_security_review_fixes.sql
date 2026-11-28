-- FS-PS04: Unified Digital Identity & Document Vault
-- Migration 006: Final SQL Security Review Fixes
-- Addresses:
--   1. SECURITY DEFINER search_path safety and execution role isolation
--   2. Audit event authenticity with strict allowlists and client restriction
--   3. Request scope immutability in terminal states
--   4. Consent revocation permanent immutability
--   5. Consistent storage policy hardening across SELECT, INSERT, UPDATE, DELETE
--   6. Authoritative authorization evaluator hardening (role restriction, safe UUID parsing)
--   7. Explicit privilege audit and role grants

-- ============================================================================
-- 1. AUTHORITATIVE CONSENT AUTHORIZATION EVALUATOR (HARDENED)
-- ============================================================================

-- Drop prior version to ensure signature and setting clean upgrade
DROP FUNCTION IF EXISTS public.verify_consent_authorization(UUID, TEXT, TEXT, TEXT);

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
    v_req_status TEXT;
    v_doc_uuid UUID;
BEGIN
    -- 1. Validate resource type parameter
    IF p_resource_type NOT IN ('profile_field', 'document') THEN
        RETURN FALSE;
    END IF;

    -- 2. Fetch consent record
    SELECT * INTO v_consent FROM public.consents WHERE id = p_consent_id;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;

    -- 3. Validate recipient context match
    IF v_consent.recipient_id <> p_recipient_id THEN
        RETURN FALSE;
    END IF;

    -- 4. Validate active status and revocation state
    IF v_consent.status <> 'active' OR v_consent.revoked_at IS NOT NULL THEN
        RETURN FALSE;
    END IF;

    -- 5. Validate expiration state dynamically against current timestamp
    IF v_consent.expires_at IS NOT NULL AND v_consent.expires_at <= NOW() THEN
        RETURN FALSE;
    END IF;

    -- 6. Validate parent consent request status is 'granted'
    SELECT status INTO v_req_status FROM public.consent_requests WHERE id = v_consent.consent_request_id;
    IF v_req_status IS NULL OR v_req_status <> 'granted' THEN
        RETURN FALSE;
    END IF;

    -- 7. Validate requested scope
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

-- Restrict function execution: prevent authenticated users from using as an authorization oracle
REVOKE ALL ON FUNCTION public.verify_consent_authorization(UUID, TEXT, TEXT, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.verify_consent_authorization(UUID, TEXT, TEXT, TEXT) FROM anon;
REVOKE ALL ON FUNCTION public.verify_consent_authorization(UUID, TEXT, TEXT, TEXT) FROM authenticated;
GRANT EXECUTE ON FUNCTION public.verify_consent_authorization(UUID, TEXT, TEXT, TEXT) TO service_role;


-- ============================================================================
-- 2. AUDIT EVENT AUTHENTICITY HARDENING (STRICT ALLOWLIST)
-- ============================================================================

DROP FUNCTION IF EXISTS public.record_access_event(UUID, TEXT, UUID, UUID, TEXT, TEXT, TEXT, TEXT, TEXT);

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
    -- Strict validation when invoked by an authenticated client
    IF v_caller_role = 'authenticated' THEN
        -- Owner must match the authenticated caller
        IF p_owner_id IS NULL OR p_owner_id <> v_caller_uid THEN
            RAISE EXCEPTION 'Security violation: Authenticated users can only record events for their own identity.';
        END IF;

        -- Strict allowlist of client-recordable event types (lifecycle only)
        -- Client can NEVER record retrieval events or consent_expired events
        IF p_event_type NOT IN ('consent_requested', 'consent_granted', 'consent_denied', 'consent_revoked') THEN
            RAISE EXCEPTION 'Security violation: Event type "%" is privileged and restricted to backend service authorization.', p_event_type;
        END IF;

        -- Strict allowlist of client outcomes
        -- Privileged outcomes ('allowed', 'denied') are restricted to backend retrieval evaluations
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

-- Grant execution to authenticated and service_role; revoke from public/anon
REVOKE ALL ON FUNCTION public.record_access_event(UUID, TEXT, UUID, UUID, TEXT, TEXT, TEXT, TEXT, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.record_access_event(UUID, TEXT, UUID, UUID, TEXT, TEXT, TEXT, TEXT, TEXT) FROM anon;
GRANT EXECUTE ON FUNCTION public.record_access_event(UUID, TEXT, UUID, UUID, TEXT, TEXT, TEXT, TEXT, TEXT) TO authenticated, service_role;


-- ============================================================================
-- 3. REQUEST SCOPE IMMUTABILITY (TERMINAL STATE ENFORCEMENT)
-- ============================================================================

-- Function to prevent scope tampering on terminal requests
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
    SELECT status INTO v_req_status FROM public.consent_requests WHERE id = v_req_id;

    IF v_req_status IS NULL THEN
        RAISE EXCEPTION 'Referenced consent request % does not exist.', v_req_id;
    END IF;

    IF v_req_status <> 'pending' THEN
        RAISE EXCEPTION 'Request scope is immutable for consent request % in terminal status "%". Scope modifications are only allowed while request is "pending".', v_req_id, v_req_status;
    END IF;

    RETURN COALESCE(NEW, OLD);
END;
$$;

DROP TRIGGER IF EXISTS trg_validate_cr_fields_mutability ON public.consent_request_fields;
CREATE TRIGGER trg_validate_cr_fields_mutability
    BEFORE INSERT OR UPDATE OR DELETE ON public.consent_request_fields
    FOR EACH ROW
    EXECUTE FUNCTION public.validate_consent_request_scope_mutability();

DROP TRIGGER IF EXISTS trg_validate_cr_docs_mutability ON public.consent_request_documents;
CREATE TRIGGER trg_validate_cr_docs_mutability
    BEFORE INSERT OR UPDATE OR DELETE ON public.consent_request_documents
    FOR EACH ROW
    EXECUTE FUNCTION public.validate_consent_request_scope_mutability();

-- Update RLS policies to enforce pending status on request scope modifications
DROP POLICY IF EXISTS "cr_fields_insert_own" ON public.consent_request_fields;
CREATE POLICY "cr_fields_insert_own"
    ON public.consent_request_fields FOR INSERT
    TO authenticated
    WITH CHECK (
        EXISTS (
            SELECT 1 FROM public.consent_requests cr
            WHERE cr.id = consent_request_fields.request_id
              AND cr.owner_id = auth.uid()
              AND cr.status = 'pending'
        )
    );

DROP POLICY IF EXISTS "cr_fields_delete_own" ON public.consent_request_fields;
CREATE POLICY "cr_fields_delete_own"
    ON public.consent_request_fields FOR DELETE
    TO authenticated
    USING (
        EXISTS (
            SELECT 1 FROM public.consent_requests cr
            WHERE cr.id = consent_request_fields.request_id
              AND cr.owner_id = auth.uid()
              AND cr.status = 'pending'
        )
    );

DROP POLICY IF EXISTS "cr_docs_insert_own" ON public.consent_request_documents;
CREATE POLICY "cr_docs_insert_own"
    ON public.consent_request_documents FOR INSERT
    TO authenticated
    WITH CHECK (
        EXISTS (
            SELECT 1 FROM public.consent_requests cr
            WHERE cr.id = consent_request_documents.request_id
              AND cr.owner_id = auth.uid()
              AND cr.status = 'pending'
        )
    );

DROP POLICY IF EXISTS "cr_docs_delete_own" ON public.consent_request_documents;
CREATE POLICY "cr_docs_delete_own"
    ON public.consent_request_documents FOR DELETE
    TO authenticated
    USING (
        EXISTS (
            SELECT 1 FROM public.consent_requests cr
            WHERE cr.id = consent_request_documents.request_id
              AND cr.owner_id = auth.uid()
              AND cr.status = 'pending'
        )
    );


-- ============================================================================
-- 4. CONSENT REVOCATION TOTAL IMMUTABILITY
-- ============================================================================

CREATE OR REPLACE FUNCTION public.validate_consent_lifecycle()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_req_status TEXT;
BEGIN
    IF (TG_OP = 'INSERT') THEN
        -- Consent can only be created if the request was approved ('granted')
        SELECT status INTO v_req_status FROM public.consent_requests WHERE id = NEW.consent_request_id;
        IF v_req_status IS NULL OR v_req_status <> 'granted' THEN
            RAISE EXCEPTION 'A consent grant cannot be created for a request with status "%". Request must be "granted".', COALESCE(v_req_status, 'NULL');
        END IF;

        IF NEW.status <> 'active' THEN
            RAISE EXCEPTION 'New consent records must be created with status "active".';
        END IF;

        IF NEW.revoked_at IS NOT NULL THEN
            RAISE EXCEPTION 'New consent records cannot be created as revoked.';
        END IF;
    END IF;

    IF (TG_OP = 'UPDATE') THEN
        -- Permanent revocation enforcement: once revoked, record is completely frozen
        IF OLD.status = 'revoked' OR OLD.revoked_at IS NOT NULL THEN
            RAISE EXCEPTION 'A revoked consent is completely immutable and cannot be updated.';
        END IF;

        -- Core grant parameters are immutable
        IF OLD.owner_id <> NEW.owner_id
           OR OLD.application_id <> NEW.application_id
           OR OLD.recipient_id <> NEW.recipient_id
           OR OLD.consent_request_id <> NEW.consent_request_id
           OR OLD.granted_at <> NEW.granted_at
           OR OLD.purpose <> NEW.purpose THEN
            RAISE EXCEPTION 'Core consent parameters (owner, application, recipient, request, granted_at, purpose) are strictly immutable.';
        END IF;

        -- Expired consents cannot be reactivated
        IF OLD.status = 'expired' AND NEW.status = 'active' THEN
            RAISE EXCEPTION 'An expired consent cannot be reactivated.';
        END IF;

        -- Setting to revoked must record revoked_at
        IF NEW.status = 'revoked' AND NEW.revoked_at IS NULL THEN
            NEW.revoked_at = NOW();
        END IF;
    END IF;

    RETURN NEW;
END;
$$;


-- ============================================================================
-- 5. CONSISTENT STORAGE POLICIES ACROSS ALL FOUR OPERATIONS
-- ============================================================================

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'storage' AND table_name = 'objects') THEN
        -- Drop all existing vault policies to ensure strict uniform replacement
        DROP POLICY IF EXISTS "vault_documents_select_own" ON storage.objects;
        DROP POLICY IF EXISTS "vault_documents_insert_own" ON storage.objects;
        DROP POLICY IF EXISTS "vault_documents_update_own" ON storage.objects;
        DROP POLICY IF EXISTS "vault_documents_delete_own" ON storage.objects;

        -- 1. SELECT Policy (Owner directory isolated, no nested traversal)
        CREATE POLICY "vault_documents_select_own"
            ON storage.objects FOR SELECT
            TO authenticated
            USING (
                bucket_id = 'vault_documents'
                AND (storage.foldername(name))[1] = auth.uid()::text
                AND (storage.foldername(name))[2] IS NULL
                AND name ~ ('^' || auth.uid()::text || '/[a-zA-Z0-9_\.\-]+$')
            );

        -- 2. INSERT Policy
        CREATE POLICY "vault_documents_insert_own"
            ON storage.objects FOR INSERT
            TO authenticated
            WITH CHECK (
                bucket_id = 'vault_documents'
                AND (storage.foldername(name))[1] = auth.uid()::text
                AND (storage.foldername(name))[2] IS NULL
                AND name ~ ('^' || auth.uid()::text || '/[a-zA-Z0-9_\.\-]+$')
            );

        -- 3. UPDATE Policy (Enforces path pattern on both current state and target state)
        CREATE POLICY "vault_documents_update_own"
            ON storage.objects FOR UPDATE
            TO authenticated
            USING (
                bucket_id = 'vault_documents'
                AND (storage.foldername(name))[1] = auth.uid()::text
                AND (storage.foldername(name))[2] IS NULL
                AND name ~ ('^' || auth.uid()::text || '/[a-zA-Z0-9_\.\-]+$')
            )
            WITH CHECK (
                bucket_id = 'vault_documents'
                AND (storage.foldername(name))[1] = auth.uid()::text
                AND (storage.foldername(name))[2] IS NULL
                AND name ~ ('^' || auth.uid()::text || '/[a-zA-Z0-9_\.\-]+$')
            );

        -- 4. DELETE Policy
        CREATE POLICY "vault_documents_delete_own"
            ON storage.objects FOR DELETE
            TO authenticated
            USING (
                bucket_id = 'vault_documents'
                AND (storage.foldername(name))[1] = auth.uid()::text
                AND (storage.foldername(name))[2] IS NULL
                AND name ~ ('^' || auth.uid()::text || '/[a-zA-Z0-9_\.\-]+$')
            );
    END IF;
END $$;


-- ============================================================================
-- 6. AUDIT TRIGGER FUNCTIONS SET search_path HARDENING
-- ============================================================================

-- Ensure all remaining trigger functions have fixed safe search_paths
CREATE OR REPLACE FUNCTION public.update_updated_at_column()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.prevent_access_logs_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
BEGIN
    RAISE EXCEPTION 'Audit log entries in access_logs are strictly immutable and cannot be updated or deleted.';
END;
$$;

CREATE OR REPLACE FUNCTION public.validate_consent_request_lifecycle()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF (TG_OP = 'UPDATE') THEN
        IF OLD.owner_id <> NEW.owner_id OR OLD.application_id <> NEW.application_id OR OLD.recipient_id <> NEW.recipient_id THEN
            RAISE EXCEPTION 'Request identities (owner_id, application_id, recipient_id) are strictly immutable.';
        END IF;

        IF OLD.status <> NEW.status THEN
            IF OLD.status IN ('granted', 'denied', 'cancelled') THEN
                RAISE EXCEPTION 'Terminal consent request status "%" cannot be modified.', OLD.status;
            END IF;

            IF OLD.status = 'pending' AND NEW.status NOT IN ('granted', 'denied', 'cancelled') THEN
                RAISE EXCEPTION 'Invalid status transition from "%" to "%".', OLD.status, NEW.status;
            END IF;
        END IF;
    END IF;

    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.validate_consent_field_scope()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_consent_status TEXT;
    v_revoked_at TIMESTAMPTZ;
    v_expires_at TIMESTAMPTZ;
    v_request_id UUID;
BEGIN
    SELECT status, revoked_at, expires_at, consent_request_id
    INTO v_consent_status, v_revoked_at, v_expires_at, v_request_id
    FROM public.consents
    WHERE id = NEW.consent_id;

    IF v_consent_status IS NULL THEN
        RAISE EXCEPTION 'Referenced consent % does not exist.', NEW.consent_id;
    END IF;

    IF v_consent_status <> 'active' OR v_revoked_at IS NOT NULL OR (v_expires_at IS NOT NULL AND v_expires_at <= NOW()) THEN
        RAISE EXCEPTION 'Cannot attach field scopes to an inactive, revoked, or expired consent.';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM public.consent_request_fields
        WHERE request_id = v_request_id AND field_key = NEW.field_key
    ) THEN
        RAISE EXCEPTION 'Field "%" was not requested in consent request %.', NEW.field_key, v_request_id;
    END IF;

    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.validate_consent_document_scope()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_consent_owner UUID;
    v_consent_status TEXT;
    v_revoked_at TIMESTAMPTZ;
    v_expires_at TIMESTAMPTZ;
    v_request_id UUID;
    v_doc_owner UUID;
    v_doc_category TEXT;
    v_doc_status TEXT;
BEGIN
    SELECT owner_id, status, revoked_at, expires_at, consent_request_id
    INTO v_consent_owner, v_consent_status, v_revoked_at, v_expires_at, v_request_id
    FROM public.consents
    WHERE id = NEW.consent_id;

    IF v_consent_owner IS NULL THEN
        RAISE EXCEPTION 'Referenced consent % does not exist.', NEW.consent_id;
    END IF;

    IF v_consent_status <> 'active' OR v_revoked_at IS NOT NULL OR (v_expires_at IS NOT NULL AND v_expires_at <= NOW()) THEN
        RAISE EXCEPTION 'Cannot attach documents to an inactive, revoked, or expired consent.';
    END IF;

    SELECT owner_id, category, status
    INTO v_doc_owner, v_doc_category, v_doc_status
    FROM public.documents
    WHERE id = NEW.document_id;

    IF v_doc_owner IS NULL THEN
        RAISE EXCEPTION 'Referenced document % does not exist.', NEW.document_id;
    END IF;

    IF v_doc_owner <> v_consent_owner THEN
        RAISE EXCEPTION 'Cross-user violation: Document % does not belong to consent owner %.', NEW.document_id, v_consent_owner;
    END IF;

    IF v_doc_status <> 'active' THEN
        RAISE EXCEPTION 'Only active documents may be granted in consent. Document status is "%".', v_doc_status;
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM public.consent_request_documents
        WHERE request_id = v_request_id AND document_category = v_doc_category
    ) THEN
        RAISE EXCEPTION 'Document category "%" was not requested in consent request %.', v_doc_category, v_request_id;
    END IF;

    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.validate_document_integrity()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF (TG_OP = 'INSERT') THEN
        IF NOT (NEW.storage_key LIKE (NEW.owner_id::text || '/%')) THEN
            RAISE EXCEPTION 'Document storage_key must be prefixed with the owner UUID: %', NEW.owner_id;
        END IF;
    END IF;

    IF (TG_OP = 'UPDATE') THEN
        IF OLD.owner_id <> NEW.owner_id THEN
            RAISE EXCEPTION 'Document owner_id cannot be changed.';
        END IF;

        IF OLD.storage_key <> NEW.storage_key THEN
            RAISE EXCEPTION 'Document storage_key cannot be changed.';
        END IF;
    END IF;

    RETURN NEW;
END;
$$;
