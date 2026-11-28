-- FS-PS04: Unified Digital Identity & Document Vault
-- Migration 002: Schema Enhancements, Referential Integrity, and Audit Immutability

-- 1. Document Table Enhancements (status and metadata)
ALTER TABLE documents
    ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'archived', 'deleted')),
    ADD COLUMN IF NOT EXISTS metadata JSONB NOT NULL DEFAULT '{}'::jsonb;

-- 2. Applications Table Enhancements (updated_at)
ALTER TABLE applications
    ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW();

-- 3. Automatic updated_at Trigger Function
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- Apply updated_at trigger across mutable core tables
DROP TRIGGER IF EXISTS trg_profiles_updated_at ON profiles;
CREATE TRIGGER trg_profiles_updated_at
    BEFORE UPDATE ON profiles
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();

DROP TRIGGER IF EXISTS trg_documents_updated_at ON documents;
CREATE TRIGGER trg_documents_updated_at
    BEFORE UPDATE ON documents
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();

DROP TRIGGER IF EXISTS trg_applications_updated_at ON applications;
CREATE TRIGGER trg_applications_updated_at
    BEFORE UPDATE ON applications
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();

DROP TRIGGER IF EXISTS trg_consent_requests_updated_at ON consent_requests;
CREATE TRIGGER trg_consent_requests_updated_at
    BEFORE UPDATE ON consent_requests
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();

DROP TRIGGER IF EXISTS trg_consents_updated_at ON consents;
CREATE TRIGGER trg_consents_updated_at
    BEFORE UPDATE ON consents
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();

-- 4. Audit Log Immutability (Enforce strictly append-only audit trail)
CREATE OR REPLACE FUNCTION prevent_access_logs_mutation()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'Audit log entries in access_logs are strictly immutable and cannot be updated or deleted.';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_prevent_access_logs_mutation ON access_logs;
CREATE TRIGGER trg_prevent_access_logs_mutation
    BEFORE UPDATE OR DELETE ON access_logs
    FOR EACH ROW
    EXECUTE FUNCTION prevent_access_logs_mutation();

-- 5. Foreign Key Constraints to auth.users (Executed when auth schema is present)
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'auth' AND table_name = 'users') THEN
        -- profiles -> auth.users
        IF NOT EXISTS (
            SELECT 1 FROM information_schema.table_constraints
            WHERE constraint_name = 'fk_profiles_auth_user' AND table_name = 'profiles'
        ) THEN
            ALTER TABLE profiles
                ADD CONSTRAINT fk_profiles_auth_user FOREIGN KEY (id) REFERENCES auth.users(id) ON DELETE CASCADE;
        END IF;

        -- documents -> auth.users
        IF NOT EXISTS (
            SELECT 1 FROM information_schema.table_constraints
            WHERE constraint_name = 'fk_documents_auth_user' AND table_name = 'documents'
        ) THEN
            ALTER TABLE documents
                ADD CONSTRAINT fk_documents_auth_user FOREIGN KEY (owner_id) REFERENCES auth.users(id) ON DELETE CASCADE;
        END IF;

        -- consent_requests -> auth.users
        IF NOT EXISTS (
            SELECT 1 FROM information_schema.table_constraints
            WHERE constraint_name = 'fk_consent_requests_auth_user' AND table_name = 'consent_requests'
        ) THEN
            ALTER TABLE consent_requests
                ADD CONSTRAINT fk_consent_requests_auth_user FOREIGN KEY (owner_id) REFERENCES auth.users(id) ON DELETE CASCADE;
        END IF;

        -- consents -> auth.users
        IF NOT EXISTS (
            SELECT 1 FROM information_schema.table_constraints
            WHERE constraint_name = 'fk_consents_auth_user' AND table_name = 'consents'
        ) THEN
            ALTER TABLE consents
                ADD CONSTRAINT fk_consents_auth_user FOREIGN KEY (owner_id) REFERENCES auth.users(id) ON DELETE CASCADE;
        END IF;

        -- access_logs -> auth.users
        IF NOT EXISTS (
            SELECT 1 FROM information_schema.table_constraints
            WHERE constraint_name = 'fk_access_logs_auth_user' AND table_name = 'access_logs'
        ) THEN
            ALTER TABLE access_logs
                ADD CONSTRAINT fk_access_logs_auth_user FOREIGN KEY (owner_id) REFERENCES auth.users(id) ON DELETE CASCADE;
        END IF;
    END IF;
END $$;

-- 6. Covering & Optimized Indexes for High-Frequency Consent & Vault Lookups
CREATE INDEX IF NOT EXISTS idx_documents_owner_status ON documents(owner_id, status);
CREATE INDEX IF NOT EXISTS idx_consents_owner_status ON consents(owner_id, status);
CREATE INDEX IF NOT EXISTS idx_consents_expires_lookup ON consents(expires_at) WHERE status = 'active';
CREATE INDEX IF NOT EXISTS idx_access_logs_owner_time ON access_logs(owner_id, created_at DESC);

-- 7. Consent Validation & Expiry Helper Functions (Stretch Goal Support)
CREATE OR REPLACE FUNCTION is_consent_active(consent_row consents)
RETURNS BOOLEAN AS $$
BEGIN
    RETURN (
        consent_row.status = 'active'
        AND consent_row.revoked_at IS NULL
        AND (consent_row.expires_at IS NULL OR consent_row.expires_at > NOW())
    );
END;
$$ LANGUAGE plpgsql IMMUTABLE;

CREATE OR REPLACE FUNCTION sync_expired_consents()
RETURNS INTEGER AS $$
DECLARE
    expired_count INTEGER;
BEGIN
    UPDATE consents
    SET status = 'expired', updated_at = NOW()
    WHERE status = 'active'
      AND expires_at IS NOT NULL
      AND expires_at <= NOW();
    GET DIAGNOSTICS expired_count = ROW_COUNT;
    RETURN expired_count;
END;
$$ LANGUAGE plpgsql;
