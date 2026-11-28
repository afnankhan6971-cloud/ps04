-- FS-PS04: Unified Digital Identity & Document Vault
-- Migration 003: Row Level Security (RLS) Policies

-- Enable Row Level Security on all 11 tables
ALTER TABLE profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE applications ENABLE ROW LEVEL SECURITY;
ALTER TABLE application_requirements ENABLE ROW LEVEL SECURITY;
ALTER TABLE consent_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE consent_request_fields ENABLE ROW LEVEL SECURITY;
ALTER TABLE consent_request_documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE consents ENABLE ROW LEVEL SECURITY;
ALTER TABLE consent_fields ENABLE ROW LEVEL SECURITY;
ALTER TABLE consent_documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE access_logs ENABLE ROW LEVEL SECURITY;

-- ============================================================================
-- 1. PROFILES POLICIES
-- ============================================================================
DROP POLICY IF EXISTS "profiles_select_own" ON profiles;
CREATE POLICY "profiles_select_own"
    ON profiles FOR SELECT
    TO authenticated
    USING (auth.uid() = id);

DROP POLICY IF EXISTS "profiles_insert_own" ON profiles;
CREATE POLICY "profiles_insert_own"
    ON profiles FOR INSERT
    TO authenticated
    WITH CHECK (auth.uid() = id);

DROP POLICY IF EXISTS "profiles_update_own" ON profiles;
CREATE POLICY "profiles_update_own"
    ON profiles FOR UPDATE
    TO authenticated
    USING (auth.uid() = id)
    WITH CHECK (auth.uid() = id);

DROP POLICY IF EXISTS "profiles_delete_own" ON profiles;
CREATE POLICY "profiles_delete_own"
    ON profiles FOR DELETE
    TO authenticated
    USING (auth.uid() = id);

-- ============================================================================
-- 2. DOCUMENTS POLICIES
-- ============================================================================
DROP POLICY IF EXISTS "documents_select_own" ON documents;
CREATE POLICY "documents_select_own"
    ON documents FOR SELECT
    TO authenticated
    USING (auth.uid() = owner_id);

DROP POLICY IF EXISTS "documents_insert_own" ON documents;
CREATE POLICY "documents_insert_own"
    ON documents FOR INSERT
    TO authenticated
    WITH CHECK (auth.uid() = owner_id);

DROP POLICY IF EXISTS "documents_update_own" ON documents;
CREATE POLICY "documents_update_own"
    ON documents FOR UPDATE
    TO authenticated
    USING (auth.uid() = owner_id)
    WITH CHECK (auth.uid() = owner_id);

DROP POLICY IF EXISTS "documents_delete_own" ON documents;
CREATE POLICY "documents_delete_own"
    ON documents FOR DELETE
    TO authenticated
    USING (auth.uid() = owner_id);

-- ============================================================================
-- 3. APPLICATIONS POLICIES (Catalogue is read-only for users)
-- ============================================================================
DROP POLICY IF EXISTS "applications_select_enabled" ON applications;
CREATE POLICY "applications_select_enabled"
    ON applications FOR SELECT
    TO authenticated, anon
    USING (enabled = TRUE);

-- No INSERT, UPDATE, or DELETE policies for authenticated/anon roles
-- Catalogue modification requires service_role or admin privileges.

-- ============================================================================
-- 4. APPLICATION REQUIREMENTS POLICIES (Read-only for users)
-- ============================================================================
DROP POLICY IF EXISTS "app_requirements_select_enabled" ON application_requirements;
CREATE POLICY "app_requirements_select_enabled"
    ON application_requirements FOR SELECT
    TO authenticated, anon
    USING (
        EXISTS (
            SELECT 1 FROM applications a
            WHERE a.id = application_requirements.application_id
              AND a.enabled = TRUE
        )
    );

-- No INSERT, UPDATE, or DELETE policies for authenticated/anon roles

-- ============================================================================
-- 5. CONSENT REQUESTS POLICIES
-- ============================================================================
DROP POLICY IF EXISTS "consent_requests_select_own" ON consent_requests;
CREATE POLICY "consent_requests_select_own"
    ON consent_requests FOR SELECT
    TO authenticated
    USING (auth.uid() = owner_id);

DROP POLICY IF EXISTS "consent_requests_insert_own" ON consent_requests;
CREATE POLICY "consent_requests_insert_own"
    ON consent_requests FOR INSERT
    TO authenticated
    WITH CHECK (auth.uid() = owner_id);

DROP POLICY IF EXISTS "consent_requests_update_own" ON consent_requests;
CREATE POLICY "consent_requests_update_own"
    ON consent_requests FOR UPDATE
    TO authenticated
    USING (auth.uid() = owner_id)
    WITH CHECK (auth.uid() = owner_id);

DROP POLICY IF EXISTS "consent_requests_delete_own" ON consent_requests;
CREATE POLICY "consent_requests_delete_own"
    ON consent_requests FOR DELETE
    TO authenticated
    USING (auth.uid() = owner_id);

-- ============================================================================
-- 6. CONSENT REQUEST FIELDS POLICIES
-- ============================================================================
DROP POLICY IF EXISTS "cr_fields_select_own" ON consent_request_fields;
CREATE POLICY "cr_fields_select_own"
    ON consent_request_fields FOR SELECT
    TO authenticated
    USING (
        EXISTS (
            SELECT 1 FROM consent_requests cr
            WHERE cr.id = consent_request_fields.request_id
              AND cr.owner_id = auth.uid()
        )
    );

DROP POLICY IF EXISTS "cr_fields_insert_own" ON consent_request_fields;
CREATE POLICY "cr_fields_insert_own"
    ON consent_request_fields FOR INSERT
    TO authenticated
    WITH CHECK (
        EXISTS (
            SELECT 1 FROM consent_requests cr
            WHERE cr.id = consent_request_fields.request_id
              AND cr.owner_id = auth.uid()
        )
    );

DROP POLICY IF EXISTS "cr_fields_delete_own" ON consent_request_fields;
CREATE POLICY "cr_fields_delete_own"
    ON consent_request_fields FOR DELETE
    TO authenticated
    USING (
        EXISTS (
            SELECT 1 FROM consent_requests cr
            WHERE cr.id = consent_request_fields.request_id
              AND cr.owner_id = auth.uid()
        )
    );

-- ============================================================================
-- 7. CONSENT REQUEST DOCUMENTS POLICIES
-- ============================================================================
DROP POLICY IF EXISTS "cr_docs_select_own" ON consent_request_documents;
CREATE POLICY "cr_docs_select_own"
    ON consent_request_documents FOR SELECT
    TO authenticated
    USING (
        EXISTS (
            SELECT 1 FROM consent_requests cr
            WHERE cr.id = consent_request_documents.request_id
              AND cr.owner_id = auth.uid()
        )
    );

DROP POLICY IF EXISTS "cr_docs_insert_own" ON consent_request_documents;
CREATE POLICY "cr_docs_insert_own"
    ON consent_request_documents FOR INSERT
    TO authenticated
    WITH CHECK (
        EXISTS (
            SELECT 1 FROM consent_requests cr
            WHERE cr.id = consent_request_documents.request_id
              AND cr.owner_id = auth.uid()
        )
    );

DROP POLICY IF EXISTS "cr_docs_delete_own" ON consent_request_documents;
CREATE POLICY "cr_docs_delete_own"
    ON consent_request_documents FOR DELETE
    TO authenticated
    USING (
        EXISTS (
            SELECT 1 FROM consent_requests cr
            WHERE cr.id = consent_request_documents.request_id
              AND cr.owner_id = auth.uid()
        )
    );

-- ============================================================================
-- 8. CONSENTS POLICIES
-- ============================================================================
DROP POLICY IF EXISTS "consents_select_own" ON consents;
CREATE POLICY "consents_select_own"
    ON consents FOR SELECT
    TO authenticated
    USING (auth.uid() = owner_id);

DROP POLICY IF EXISTS "consents_insert_own" ON consents;
CREATE POLICY "consents_insert_own"
    ON consents FOR INSERT
    TO authenticated
    WITH CHECK (auth.uid() = owner_id);

DROP POLICY IF EXISTS "consents_update_own" ON consents;
CREATE POLICY "consents_update_own"
    ON consents FOR UPDATE
    TO authenticated
    USING (auth.uid() = owner_id)
    WITH CHECK (auth.uid() = owner_id);

-- Notice: No DELETE policy for consents. Historical grant records are preserved for audit.

-- ============================================================================
-- 9. CONSENT FIELDS POLICIES
-- ============================================================================
DROP POLICY IF EXISTS "consent_fields_select_own" ON consent_fields;
CREATE POLICY "consent_fields_select_own"
    ON consent_fields FOR SELECT
    TO authenticated
    USING (
        EXISTS (
            SELECT 1 FROM consents c
            WHERE c.id = consent_fields.consent_id
              AND c.owner_id = auth.uid()
        )
    );

DROP POLICY IF EXISTS "consent_fields_insert_own" ON consent_fields;
CREATE POLICY "consent_fields_insert_own"
    ON consent_fields FOR INSERT
    TO authenticated
    WITH CHECK (
        EXISTS (
            SELECT 1 FROM consents c
            WHERE c.id = consent_fields.consent_id
              AND c.owner_id = auth.uid()
        )
    );

-- No UPDATE or DELETE policies for ordinary users.

-- ============================================================================
-- 10. CONSENT DOCUMENTS POLICIES (Enforce ownership of both consent and document)
-- ============================================================================
DROP POLICY IF EXISTS "consent_docs_select_own" ON consent_documents;
CREATE POLICY "consent_docs_select_own"
    ON consent_documents FOR SELECT
    TO authenticated
    USING (
        EXISTS (
            SELECT 1 FROM consents c
            WHERE c.id = consent_documents.consent_id
              AND c.owner_id = auth.uid()
        )
    );

DROP POLICY IF EXISTS "consent_docs_insert_own" ON consent_documents;
CREATE POLICY "consent_docs_insert_own"
    ON consent_documents FOR INSERT
    TO authenticated
    WITH CHECK (
        EXISTS (
            SELECT 1 FROM consents c
            JOIN documents d ON d.id = consent_documents.document_id
            WHERE c.id = consent_documents.consent_id
              AND c.owner_id = auth.uid()
              AND d.owner_id = auth.uid()
        )
    );

-- No UPDATE or DELETE policies for ordinary users.

-- ============================================================================
-- 11. ACCESS LOGS POLICIES (Append-only audit trail)
-- ============================================================================
DROP POLICY IF EXISTS "access_logs_select_own" ON access_logs;
CREATE POLICY "access_logs_select_own"
    ON access_logs FOR SELECT
    TO authenticated
    USING (auth.uid() = owner_id);

DROP POLICY IF EXISTS "access_logs_insert_own" ON access_logs;
CREATE POLICY "access_logs_insert_own"
    ON access_logs FOR INSERT
    TO authenticated
    WITH CHECK (auth.uid() = owner_id);

-- No UPDATE or DELETE policies for access_logs.
-- Audit trail is strictly immutable.
