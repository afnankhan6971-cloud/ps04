-- FS-PS04: Unified Digital Identity & Document Vault Schema
-- Authoritative Relational DDL for PostgreSQL / Supabase
-- Uses native gen_random_uuid() built into PostgreSQL 13+ (no extensions required)

-- 1. Profiles
CREATE TABLE IF NOT EXISTS profiles (
    id UUID PRIMARY KEY,
    full_name TEXT NOT NULL,
    date_of_birth TEXT,
    email TEXT NOT NULL,
    phone TEXT NOT NULL,
    address_line TEXT,
    city TEXT,
    state TEXT,
    postal_code TEXT,
    institution TEXT,
    degree TEXT,
    branch TEXT,
    semester TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Documents
CREATE TABLE IF NOT EXISTS documents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id UUID NOT NULL,
    category TEXT NOT NULL CHECK (category IN ('resume', 'student_id', 'transcript', 'income_certificate', 'address_proof', 'other')),
    display_name TEXT NOT NULL,
    original_filename TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    storage_key TEXT UNIQUE NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_documents_owner ON documents(owner_id);
CREATE INDEX IF NOT EXISTS idx_documents_category ON documents(category);

-- 3. Applications
CREATE TABLE IF NOT EXISTS applications (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    recipient_label TEXT NOT NULL,
    purpose TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 4. Application Requirements
CREATE TABLE IF NOT EXISTS application_requirements (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    application_id UUID NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    requirement_type TEXT NOT NULL CHECK (requirement_type IN ('profile_field', 'document_category')),
    requirement_key TEXT NOT NULL,
    required BOOLEAN NOT NULL DEFAULT TRUE,
    CONSTRAINT uq_app_requirement UNIQUE (application_id, requirement_type, requirement_key)
);
CREATE INDEX IF NOT EXISTS idx_app_req_app_id ON application_requirements(application_id);

-- 5. Consent Requests
CREATE TABLE IF NOT EXISTS consent_requests (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id UUID NOT NULL,
    application_id UUID NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    recipient_id TEXT NOT NULL,
    purpose TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'granted', 'denied', 'cancelled')) DEFAULT 'pending',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_consent_requests_owner ON consent_requests(owner_id);
CREATE INDEX IF NOT EXISTS idx_consent_requests_app ON consent_requests(application_id);

-- 6. Consent Request Fields
CREATE TABLE IF NOT EXISTS consent_request_fields (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    request_id UUID NOT NULL REFERENCES consent_requests(id) ON DELETE CASCADE,
    field_key TEXT NOT NULL,
    CONSTRAINT uq_request_field UNIQUE (request_id, field_key)
);

-- 7. Consent Request Documents
CREATE TABLE IF NOT EXISTS consent_request_documents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    request_id UUID NOT NULL REFERENCES consent_requests(id) ON DELETE CASCADE,
    document_category TEXT NOT NULL,
    CONSTRAINT uq_request_document UNIQUE (request_id, document_category)
);

-- 8. Consents
CREATE TABLE IF NOT EXISTS consents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id UUID NOT NULL,
    application_id UUID NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    recipient_id TEXT NOT NULL,
    consent_request_id UUID NOT NULL REFERENCES consent_requests(id) ON DELETE CASCADE,
    purpose TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'revoked', 'expired')) DEFAULT 'active',
    granted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_consents_owner ON consents(owner_id);
CREATE INDEX IF NOT EXISTS idx_consents_recipient ON consents(recipient_id);
CREATE INDEX IF NOT EXISTS idx_consents_status ON consents(status);

-- 9. Consent Fields
CREATE TABLE IF NOT EXISTS consent_fields (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    consent_id UUID NOT NULL REFERENCES consents(id) ON DELETE CASCADE,
    field_key TEXT NOT NULL,
    CONSTRAINT uq_consent_field UNIQUE (consent_id, field_key)
);
CREATE INDEX IF NOT EXISTS idx_consent_fields_cid ON consent_fields(consent_id);

-- 10. Consent Documents
CREATE TABLE IF NOT EXISTS consent_documents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    consent_id UUID NOT NULL REFERENCES consents(id) ON DELETE CASCADE,
    document_id UUID NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    CONSTRAINT uq_consent_doc UNIQUE (consent_id, document_id)
);
CREATE INDEX IF NOT EXISTS idx_consent_docs_cid ON consent_documents(consent_id);

-- 11. Access Logs
CREATE TABLE IF NOT EXISTS access_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id UUID NOT NULL,
    recipient_id TEXT NOT NULL,
    application_id UUID,
    consent_id UUID,
    event_type TEXT NOT NULL CHECK (event_type IN (
        'consent_requested',
        'consent_granted',
        'consent_denied',
        'retrieval_attempted',
        'retrieval_allowed',
        'retrieval_denied',
        'consent_revoked',
        'consent_expired'
    )),
    resource_type TEXT,
    resource_id TEXT,
    outcome TEXT NOT NULL CHECK (outcome IN ('success', 'failure', 'allowed', 'denied')),
    reason TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_access_logs_owner ON access_logs(owner_id);
CREATE INDEX IF NOT EXISTS idx_access_logs_consent ON access_logs(consent_id);
CREATE INDEX IF NOT EXISTS idx_access_logs_created ON access_logs(created_at DESC);
