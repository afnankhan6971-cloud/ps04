-- FS-PS04: Unified Digital Identity & Document Vault
-- Migration 005: Security Hardening, Relational Invariants, Lifecycle Enforcement, and Audit Authenticity

-- ============================================================================
-- 1. CONSENT AUTHORIZATION INTEGRITY & REFERENTIAL CONSISTENCY
-- ============================================================================

-- Enforce that a consent must strictly match the owner, application, and recipient
-- of its originating consent_request. This prevents cross-tenant or mismatched consent binding.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.table_constraints
        WHERE constraint_name = 'uq_consent_requests_quadruple' AND table_name = 'consent_requests'
    ) THEN
        ALTER TABLE consent_requests
            ADD CONSTRAINT uq_consent_requests_quadruple
            UNIQUE (id, owner_id, application_id, recipient_id);
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM information_schema.table_constraints
        WHERE constraint_name = 'fk_consents_request_consistency' AND table_name = 'consents'
    ) THEN
        ALTER TABLE consents
            ADD CONSTRAINT fk_consents_request_consistency
            FOREIGN KEY (consent_request_id, owner_id, application_id, recipient_id)
            REFERENCES consent_requests(id, owner_id, application_id, recipient_id)
            ON DELETE CASCADE;
    END IF;
END $$;

-- ============================================================================
-- 2. CONSENT LIFECYCLE & STATE TRANSITION ENFORCEMENT
-- ============================================================================

-- Function to validate consent request lifecycle and immutability
CREATE OR REPLACE FUNCTION validate_consent_request_lifecycle()
RETURNS TRIGGER AS $$
BEGIN
    -- Immutability check for core relational identity
    IF (TG_OP = 'UPDATE') THEN
        IF OLD.owner_id <> NEW.owner_id OR OLD.application_id <> NEW.application_id OR OLD.recipient_id <> NEW.recipient_id THEN
            RAISE EXCEPTION 'Request identities (owner_id, application_id, recipient_id) are strictly immutable.';
        END IF;

        -- State transition validation
        IF OLD.status <> NEW.status THEN
            -- From terminal states, no transition is allowed
            IF OLD.status IN ('granted', 'denied', 'cancelled') THEN
                RAISE EXCEPTION 'Terminal consent request status "%" cannot be modified.', OLD.status;
            END IF;

            -- From pending, only allowed transitions are granted, denied, cancelled
            IF OLD.status = 'pending' AND NEW.status NOT IN ('granted', 'denied', 'cancelled') THEN
                RAISE EXCEPTION 'Invalid status transition from "%" to "%".', OLD.status, NEW.status;
            END IF;
        END IF;
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_validate_consent_request_lifecycle ON consent_requests;
CREATE TRIGGER trg_validate_consent_request_lifecycle
    BEFORE UPDATE ON consent_requests
    FOR EACH ROW
    EXECUTE FUNCTION validate_consent_request_lifecycle();


-- Function to validate consent lifecycle, state transitions, and permanent revocation
CREATE OR REPLACE FUNCTION validate_consent_lifecycle()
RETURNS TRIGGER AS $$
DECLARE
    v_req_status TEXT;
BEGIN
    IF (TG_OP = 'INSERT') THEN
        -- A consent can only be created if the corresponding consent_request has been approved ('granted')
        SELECT status INTO v_req_status FROM consent_requests WHERE id = NEW.consent_request_id;
        IF v_req_status IS NULL OR v_req_status <> 'granted' THEN
            RAISE EXCEPTION 'A consent grant cannot be created for a request with status "%". Request must be "granted".', COALESCE(v_req_status, 'NULL');
        END IF;

        -- Initial status must be 'active'
        IF NEW.status <> 'active' THEN
            RAISE EXCEPTION 'New consent records must be created with status "active".';
        END IF;

        -- Ensure revoked_at is NULL initially
        IF NEW.revoked_at IS NOT NULL THEN
            RAISE EXCEPTION 'New consent records cannot be created as revoked.';
        END IF;
    END IF;

    IF (TG_OP = 'UPDATE') THEN
        -- Core relationship identity cannot be modified
        IF OLD.owner_id <> NEW.owner_id
           OR OLD.application_id <> NEW.application_id
           OR OLD.recipient_id <> NEW.recipient_id
           OR OLD.consent_request_id <> NEW.consent_request_id
           OR OLD.granted_at <> NEW.granted_at THEN
            RAISE EXCEPTION 'Core consent parameters (owner, application, recipient, request, granted_at) are strictly immutable.';
        END IF;

        -- Permanent revocation enforcement: once revoked, never active again
        IF OLD.status = 'revoked' OR OLD.revoked_at IS NOT NULL THEN
            IF NEW.status <> 'revoked' OR NEW.revoked_at IS NULL THEN
                RAISE EXCEPTION 'A revoked consent is permanently invalidated and cannot be reactivated or modified.';
            END IF;
        END IF;

        -- Expired consents cannot be reactivated
        IF OLD.status = 'expired' AND NEW.status = 'active' THEN
            RAISE EXCEPTION 'An expired consent cannot be reactivated.';
        END IF;

        -- When transitioning to revoked, ensure revoked_at is recorded
        IF NEW.status = 'revoked' AND NEW.revoked_at IS NULL THEN
            NEW.revoked_at = NOW();
        END IF;
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_validate_consent_lifecycle ON consents;
CREATE TRIGGER trg_validate_consent_lifecycle
    BEFORE INSERT OR UPDATE ON consents
    FOR EACH ROW
    EXECUTE FUNCTION validate_consent_lifecycle();


-- ============================================================================
-- 3. SCOPE INTEGRITY (CONSENT FIELDS & CONSENT DOCUMENTS)
-- ============================================================================

-- Function to ensure granted fields were explicitly requested in the consent request
CREATE OR REPLACE FUNCTION validate_consent_field_scope()
RETURNS TRIGGER AS $$
DECLARE
    v_consent_status TEXT;
    v_revoked_at TIMESTAMPTZ;
    v_expires_at TIMESTAMPTZ;
    v_request_id UUID;
BEGIN
    SELECT status, revoked_at, expires_at, consent_request_id
    INTO v_consent_status, v_revoked_at, v_expires_at, v_request_id
    FROM consents
    WHERE id = NEW.consent_id;

    IF v_consent_status IS NULL THEN
        RAISE EXCEPTION 'Referenced consent % does not exist.', NEW.consent_id;
    END IF;

    -- Cannot add fields to a revoked or expired consent
    IF v_consent_status <> 'active' OR v_revoked_at IS NOT NULL OR (v_expires_at IS NOT NULL AND v_expires_at <= NOW()) THEN
        RAISE EXCEPTION 'Cannot attach field scopes to an inactive, revoked, or expired consent.';
    END IF;

    -- Validate field was in originating request
    IF NOT EXISTS (
        SELECT 1 FROM consent_request_fields
        WHERE request_id = v_request_id AND field_key = NEW.field_key
    ) THEN
        RAISE EXCEPTION 'Field "%" was not requested in consent request %.', NEW.field_key, v_request_id;
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_validate_consent_field_scope ON consent_fields;
CREATE TRIGGER trg_validate_consent_field_scope
    BEFORE INSERT ON consent_fields
    FOR EACH ROW
    EXECUTE FUNCTION validate_consent_field_scope();


-- Function to ensure granted documents belong to owner and match requested categories
CREATE OR REPLACE FUNCTION validate_consent_document_scope()
RETURNS TRIGGER AS $$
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
    -- Fetch consent details
    SELECT owner_id, status, revoked_at, expires_at, consent_request_id
    INTO v_consent_owner, v_consent_status, v_revoked_at, v_expires_at, v_request_id
    FROM consents
    WHERE id = NEW.consent_id;

    IF v_consent_owner IS NULL THEN
        RAISE EXCEPTION 'Referenced consent % does not exist.', NEW.consent_id;
    END IF;

    -- Inactive consent check
    IF v_consent_status <> 'active' OR v_revoked_at IS NOT NULL OR (v_expires_at IS NOT NULL AND v_expires_at <= NOW()) THEN
        RAISE EXCEPTION 'Cannot attach documents to an inactive, revoked, or expired consent.';
    END IF;

    -- Fetch document details
    SELECT owner_id, category, status
    INTO v_doc_owner, v_doc_category, v_doc_status
    FROM documents
    WHERE id = NEW.document_id;

    IF v_doc_owner IS NULL THEN
        RAISE EXCEPTION 'Referenced document % does not exist.', NEW.document_id;
    END IF;

    -- Ownership verification (cross-user graft prevention)
    IF v_doc_owner <> v_consent_owner THEN
        RAISE EXCEPTION 'Cross-user violation: Document % does not belong to consent owner %.', NEW.document_id, v_consent_owner;
    END IF;

    -- Active status verification
    IF v_doc_status <> 'active' THEN
        RAISE EXCEPTION 'Only active documents may be granted in consent. Document status is "%".', v_doc_status;
    END IF;

    -- Category match verification against originating request
    IF NOT EXISTS (
        SELECT 1 FROM consent_request_documents
        WHERE request_id = v_request_id AND document_category = v_doc_category
    ) THEN
        RAISE EXCEPTION 'Document category "%" was not requested in consent request %.', v_doc_category, v_request_id;
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_validate_consent_document_scope ON consent_documents;
CREATE TRIGGER trg_validate_consent_document_scope
    BEFORE INSERT ON consent_documents
    FOR EACH ROW
    EXECUTE FUNCTION validate_consent_document_scope();


-- ============================================================================
-- 4. DOCUMENT METADATA IMMUTABILITY & PATH INTEGRITY
-- ============================================================================

CREATE OR REPLACE FUNCTION validate_document_integrity()
RETURNS TRIGGER AS $$
BEGIN
    IF (TG_OP = 'INSERT') THEN
        -- Ensure storage_key is scoped to owner_id
        IF NOT (NEW.storage_key LIKE (NEW.owner_id::text || '/%')) THEN
            RAISE EXCEPTION 'Document storage_key must be prefixed with the owner UUID: %', NEW.owner_id;
        END IF;
    END IF;

    IF (TG_OP = 'UPDATE') THEN
        -- Ownership and storage key are immutable
        IF OLD.owner_id <> NEW.owner_id THEN
            RAISE EXCEPTION 'Document owner_id cannot be changed.';
        END IF;

        IF OLD.storage_key <> NEW.storage_key THEN
            RAISE EXCEPTION 'Document storage_key cannot be changed.';
        END IF;
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_validate_document_integrity ON documents;
CREATE TRIGGER trg_validate_document_integrity
    BEFORE INSERT OR UPDATE ON documents
    FOR EACH ROW
    EXECUTE FUNCTION validate_document_integrity();


-- ============================================================================
-- 5. AUDIT LOG AUTHENTICITY HARDENING
-- ============================================================================

-- Drop permissive client-side INSERT policy on access_logs
-- Authenticated users must not be able to arbitrarily forge audit logs directly.
DROP POLICY IF EXISTS "access_logs_insert_own" ON access_logs;

-- Restricted Logging Function
-- Controlled entry point for writing audit records with authenticity checks.
CREATE OR REPLACE FUNCTION record_access_event(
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
SET search_path = public
AS $$
DECLARE
    v_log_id UUID;
    v_caller_role TEXT := auth.role();
    v_caller_uid UUID := auth.uid();
BEGIN
    -- If called by authenticated user, enforce that owner_id matches their identity
    -- and disallow fabricating third-party access events
    IF v_caller_role = 'authenticated' THEN
        IF p_owner_id <> v_caller_uid THEN
            RAISE EXCEPTION 'Security error: Authenticated users can only record events for themselves.';
        END IF;

        -- Disallow fabrication of privileged retrieval outcomes by client
        IF p_event_type IN ('retrieval_allowed', 'retrieval_denied', 'retrieval_attempted') THEN
            RAISE EXCEPTION 'Security error: Privileged retrieval events can only be recorded by backend service authorization.';
        END IF;
    END IF;

    INSERT INTO access_logs (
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


-- ============================================================================
-- 6. AUTHORITATIVE CONSENT AUTHORIZATION EVALUATOR
-- ============================================================================

-- Evaluates authorization strictly against DB state:
-- Checks consent existence, recipient context, active status, unrevoked state,
-- unexpired timestamp, parent request 'granted' status, and granted scope membership.
CREATE OR REPLACE FUNCTION verify_consent_authorization(
    p_consent_id UUID,
    p_recipient_id TEXT,
    p_resource_type TEXT, -- 'profile_field' or 'document'
    p_resource_key TEXT   -- field key name (e.g., 'full_name') or document UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
STABLE
AS $$
DECLARE
    v_consent consents%ROWTYPE;
    v_req_status TEXT;
BEGIN
    -- 1. Fetch consent record
    SELECT * INTO v_consent FROM consents WHERE id = p_consent_id;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;

    -- 2. Validate recipient match
    IF v_consent.recipient_id <> p_recipient_id THEN
        RETURN FALSE;
    END IF;

    -- 3. Validate active status and revocation state
    IF v_consent.status <> 'active' OR v_consent.revoked_at IS NOT NULL THEN
        RETURN FALSE;
    END IF;

    -- 4. Validate expiration state (dynamically evaluated against current time)
    IF v_consent.expires_at IS NOT NULL AND v_consent.expires_at <= NOW() THEN
        RETURN FALSE;
    END IF;

    -- 5. Validate parent consent request status
    SELECT status INTO v_req_status FROM consent_requests WHERE id = v_consent.consent_request_id;
    IF v_req_status IS NULL OR v_req_status <> 'granted' THEN
        RETURN FALSE;
    END IF;

    -- 6. Validate scope membership
    IF p_resource_type = 'profile_field' THEN
        RETURN EXISTS (
            SELECT 1 FROM consent_fields
            WHERE consent_id = p_consent_id AND field_key = p_resource_key
        );
    ELSIF p_resource_type = 'document' THEN
        RETURN EXISTS (
            SELECT 1
            FROM consent_documents cd
            JOIN documents d ON d.id = cd.document_id
            WHERE cd.consent_id = p_consent_id
              AND cd.document_id = p_resource_key::uuid
              AND d.owner_id = v_consent.owner_id
              AND d.status = 'active'
        );
    ELSE
        RETURN FALSE;
    END IF;
END;
$$;


-- ============================================================================
-- 7. STORAGE OBJECTS HARDENING
-- ============================================================================

-- Restrict uploads to strict two-segment paths: {owner_id}/{filename}
-- Disallowing directory traversal or nested subfolders
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'storage' AND table_name = 'objects') THEN
        DROP POLICY IF EXISTS "vault_documents_insert_own" ON storage.objects;
        CREATE POLICY "vault_documents_insert_own"
            ON storage.objects FOR INSERT
            TO authenticated
            WITH CHECK (
                bucket_id = 'vault_documents'
                AND (storage.foldername(name))[1] = auth.uid()::text
                AND (storage.foldername(name))[2] IS NULL
                AND name ~ ('^' || auth.uid()::text || '/[a-zA-Z0-9_\.\-]+$')
            );
    END IF;
END $$;
