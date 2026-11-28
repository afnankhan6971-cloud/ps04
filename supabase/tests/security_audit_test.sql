-- ============================================================================
-- FS-PS04: Comprehensive Multi-Role PostgreSQL Security & Privilege Test Suite
-- Executes genuine RLS tests by switching between unprivileged database roles:
--   - 'anon' (unauthenticated web client)
--   - 'authenticated' (User A vs User B JWT simulation)
--   - 'service_role' (backend authorization service)
--
-- Execution Instructions:
--   psql -d <connection_string> -f supabase/tests/security_audit_test.sql
--
-- Environment Compatibility:
--   - Supabase-compatible environments: Respects native auth and storage functions.
--   - Standalone PostgreSQL environments: Conditionally defines mock helpers without
--     overwriting platform functions.
--
-- Safety: Completely enclosed within a self-reversing transaction (ROLLBACK).
-- Stop execution immediately on any SQL failure to prevent false positives.
-- ============================================================================

\set ON_ERROR_STOP on

BEGIN;

\echo '======================================================================'
\echo 'FS-PS04: MULTI-ROLE SECURITY & PRIVILEGE VERIFICATION SUITE'
\echo '======================================================================'

-- ----------------------------------------------------------------------------
-- STEP 1: SAFE TESTING ENVIRONMENT SETUP (Executed as database owner)
-- ----------------------------------------------------------------------------

-- Ensure test roles exist if testing in standalone PostgreSQL
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
        CREATE ROLE anon NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
        CREATE ROLE authenticated NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'service_role') THEN
        CREATE ROLE service_role NOLOGIN;
    END IF;
END $$;

-- Conditionally create auth schema & helpers only if they DO NOT exist
-- (Prevents overwriting native Supabase platform functions)
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.schemata WHERE schema_name = 'auth') THEN
        CREATE SCHEMA auth;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'auth' AND table_name = 'users') THEN
        CREATE TABLE auth.users (
            id UUID PRIMARY KEY,
            email TEXT UNIQUE
        );
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'auth' AND p.proname = 'uid'
    ) THEN
        EXECUTE $fn$
            CREATE FUNCTION auth.uid() RETURNS UUID AS $body$
            BEGIN
                RETURN NULLIF(current_setting('request.jwt.claim.sub', true), '')::uuid;
            EXCEPTION WHEN OTHERS THEN
                RETURN NULL;
            END;
            $body$ LANGUAGE plpgsql STABLE;
        $fn$;
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'auth' AND p.proname = 'role'
    ) THEN
        EXECUTE $fn$
            CREATE FUNCTION auth.role() RETURNS TEXT AS $body$
            BEGIN
                RETURN COALESCE(NULLIF(current_setting('request.jwt.claim.role', true), ''), 'anon');
            END;
            $body$ LANGUAGE plpgsql STABLE;
        $fn$;
    END IF;
END $$;

-- Conditionally create storage schema & mock objects only if they DO NOT exist
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.schemata WHERE schema_name = 'storage') THEN
        CREATE SCHEMA storage;
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'storage' AND p.proname = 'foldername'
    ) THEN
        EXECUTE $fn$
            CREATE FUNCTION storage.foldername(name text) RETURNS text[] AS $body$
            DECLARE
                parts text[];
            BEGIN
                parts := string_to_array(name, '/');
                IF array_length(parts, 1) > 1 THEN
                    RETURN parts[1:array_length(parts, 1)-1];
                ELSE
                    RETURN ARRAY[]::text[];
                END IF;
            END;
            $body$ LANGUAGE plpgsql IMMUTABLE;
        $fn$;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'storage' AND table_name = 'buckets') THEN
        CREATE TABLE storage.buckets (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            public BOOLEAN NOT NULL DEFAULT FALSE,
            file_size_limit BIGINT,
            allowed_mime_types TEXT[]
        );
    END IF;

    IF NOT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'storage' AND table_name = 'objects') THEN
        CREATE TABLE storage.objects (
            id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            bucket_id TEXT NOT NULL REFERENCES storage.buckets(id),
            name TEXT NOT NULL,
            owner UUID,
            created_at TIMESTAMPTZ DEFAULT NOW(),
            updated_at TIMESTAMPTZ DEFAULT NOW()
        );
    END IF;
END $$;

-- Verify storage.objects exists and has RLS enabled via PostgreSQL catalog metadata
DO $$
DECLARE
    v_table_exists BOOLEAN;
    v_rls_enabled BOOLEAN;
    v_table_owner TEXT;
BEGIN
    -- 1. Verify storage.objects exists in catalog
    SELECT EXISTS (
        SELECT 1 FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'storage' AND c.relname = 'objects' AND c.relkind = 'r'
    ) INTO v_table_exists;

    IF NOT v_table_exists THEN
        RAISE EXCEPTION 'TEST SETUP FAILURE: storage.objects table does not exist';
    END IF;

    -- 2. Verify RLS metadata via pg_class.relrowsecurity
    SELECT r.rolname, c.relrowsecurity
    INTO v_table_owner, v_rls_enabled
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    JOIN pg_roles r ON r.oid = c.relowner
    WHERE n.nspname = 'storage' AND c.relname = 'objects';

    -- In standalone test environment where mock table was created by current user, enable RLS
    IF NOT v_rls_enabled AND v_table_owner = CURRENT_USER THEN
        EXECUTE 'ALTER TABLE storage.objects ENABLE ROW LEVEL SECURITY';
        SELECT c.relrowsecurity INTO v_rls_enabled
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'storage' AND c.relname = 'objects';
    END IF;

    -- Fail explicitly if RLS is not active
    IF NOT v_rls_enabled THEN
        RAISE EXCEPTION 'TEST SECURITY VIOLATION: storage.objects does not have Row Level Security enabled (relrowsecurity = false)';
    END IF;
END $$;

-- Establish testing grants for unprivileged roles
GRANT USAGE ON SCHEMA public, auth, storage TO anon, authenticated, service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO authenticated, service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA storage TO authenticated, service_role;
GRANT SELECT ON public.applications, public.application_requirements TO anon;
REVOKE INSERT, UPDATE, DELETE ON public.access_logs FROM authenticated;
REVOKE INSERT, UPDATE, DELETE ON public.applications, public.application_requirements FROM authenticated;
REVOKE UPDATE, DELETE ON public.consent_fields, public.consent_documents FROM authenticated;
REVOKE DELETE ON public.consents FROM authenticated;

-- ----------------------------------------------------------------------------
-- STEP 2: FIXTURE SETUP WITH STRICT LIFECYCLE COMPLIANCE
-- ----------------------------------------------------------------------------

DO $$
DECLARE
    v_user_a UUID := '11111111-1111-1111-1111-111111111111';
    v_user_b UUID := '22222222-2222-2222-2222-222222222222';
    v_app_id UUID := 'a1111111-1111-1111-1111-111111111111';
    v_req_term_id UUID := 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb';
    v_consent_active_id UUID := 'cccccccc-cccc-cccc-cccc-cccccccccccc';
    v_consent_revoked_id UUID := 'dddddddd-dddd-dddd-dddd-dddddddddddd';
    v_consent_expired_id UUID := 'eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee';
    v_doc_a UUID := '99999999-9999-9999-9999-999999999999';
    v_doc_b UUID := '88888888-8888-8888-8888-888888888888';
BEGIN
    -- 1. Insert test users
    INSERT INTO auth.users (id, email) VALUES
        (v_user_a, 'user_a@example.edu'),
        (v_user_b, 'user_b@example.edu')
    ON CONFLICT (id) DO NOTHING;

    -- 2. Insert profiles
    INSERT INTO public.profiles (id, full_name, email, phone, institution, degree, branch, semester) VALUES
        (v_user_a, 'Aarav Sharma', 'user_a@example.edu', '+91 98765 43210', 'State Tech', 'B.Tech', 'CSE', '6th'),
        (v_user_b, 'Priya Patel', 'user_b@example.edu', '+91 98765 43211', 'City University', 'B.Sc', 'IT', '4th')
    ON CONFLICT (id) DO NOTHING;

    -- 3. Insert documents
    INSERT INTO public.documents (id, owner_id, category, display_name, original_filename, mime_type, file_size, storage_key, status) VALUES
        (v_doc_a, v_user_a, 'transcript', 'Semester 5 Marks Card', 'marks.pdf', 'application/pdf', 1024, v_user_a || '/marks.pdf', 'active'),
        (v_doc_b, v_user_b, 'transcript', 'Priya Marks Card', 'priya.pdf', 'application/pdf', 1024, v_user_b || '/priya.pdf', 'active')
    ON CONFLICT (id) DO NOTHING;

    -- 4. Insert storage bucket and initial objects
    INSERT INTO storage.buckets (id, name, public) VALUES ('vault_documents', 'vault_documents', FALSE) ON CONFLICT (id) DO NOTHING;
    INSERT INTO storage.objects (id, bucket_id, name, owner) VALUES
        (gen_random_uuid(), 'vault_documents', v_user_a || '/marks.pdf', v_user_a),
        (gen_random_uuid(), 'vault_documents', v_user_b || '/priya.pdf', v_user_b);

    -- 5. Insert demo application
    INSERT INTO public.applications (id, slug, name, description, recipient_label, purpose, enabled) VALUES
        (v_app_id, 'test-app', 'Test App', 'Desc', 'Dept of Higher Education', 'Verification', TRUE)
    ON CONFLICT (id) DO NOTHING;

    -- 6. STRICT LIFECYCLE FOR CONSENT REQUEST:
    --    Step A: Insert request in initial 'pending' state
    INSERT INTO public.consent_requests (id, owner_id, application_id, recipient_id, purpose, status) VALUES
        (v_req_term_id, v_user_a, v_app_id, 'Dept of Higher Education', 'Verification', 'pending')
    ON CONFLICT (id) DO NOTHING;

    --    Step B: Insert requested scope while request is 'pending' (satisfies validate_consent_request_scope_mutability trigger)
    INSERT INTO public.consent_request_fields (id, request_id, field_key) VALUES (gen_random_uuid(), v_req_term_id, 'full_name');
    INSERT INTO public.consent_request_documents (id, request_id, document_category) VALUES (gen_random_uuid(), v_req_term_id, 'transcript');

    --    Step C: Transition request status from 'pending' to 'granted'
    UPDATE public.consent_requests SET status = 'granted' WHERE id = v_req_term_id;

    -- 7. Insert Active Consent
    INSERT INTO public.consents (id, owner_id, application_id, recipient_id, consent_request_id, purpose, status, granted_at, expires_at) VALUES
        (v_consent_active_id, v_user_a, v_app_id, 'Dept of Higher Education', v_req_term_id, 'Verification', 'active', NOW(), NOW() + INTERVAL '1 day')
    ON CONFLICT (id) DO NOTHING;

    INSERT INTO public.consent_fields (id, consent_id, field_key) VALUES (gen_random_uuid(), v_consent_active_id, 'full_name');
    INSERT INTO public.consent_documents (id, consent_id, document_id) VALUES (gen_random_uuid(), v_consent_active_id, v_doc_a);

    -- 8. Insert Revoked Consent (Authentic lifecycle: created as active, then updated to revoked)
    INSERT INTO public.consents (id, owner_id, application_id, recipient_id, consent_request_id, purpose, status, granted_at) VALUES
        (v_consent_revoked_id, v_user_a, v_app_id, 'Dept of Higher Education', v_req_term_id, 'Verification', 'active', NOW() - INTERVAL '1 day')
    ON CONFLICT (id) DO NOTHING;

    UPDATE public.consents
    SET status = 'revoked', revoked_at = NOW()
    WHERE id = v_consent_revoked_id;

    -- 9. Insert Expired Consent
    INSERT INTO public.consents (id, owner_id, application_id, recipient_id, consent_request_id, purpose, status, granted_at, expires_at) VALUES
        (v_consent_expired_id, v_user_a, v_app_id, 'Dept of Higher Education', v_req_term_id, 'Verification', 'active', NOW() - INTERVAL '2 days', NOW() - INTERVAL '1 hour')
    ON CONFLICT (id) DO NOTHING;

    RAISE NOTICE '[SERVER VERIFIED] Step 1 & 2: Environment initialized and fixtures created with valid lifecycle sequencing.';
END $$;

\echo '[PASS] Step 1 & 2: Environment initialized and fixtures created with valid lifecycle sequencing.'

-- ----------------------------------------------------------------------------
-- STEP 3: ACTUAL RLS ENFORCEMENT UNDER RESTRICTED ROLE 'authenticated'
-- ----------------------------------------------------------------------------

-- Simulate User A session
SET LOCAL ROLE authenticated;
SET LOCAL "request.jwt.claim.sub" = '11111111-1111-1111-1111-111111111111';
SET LOCAL "request.jwt.claim.role" = 'authenticated';

DO $$
DECLARE
    v_count INT;
    v_updated INT;
BEGIN
    -- 3.1: Profile cross-user read denial
    SELECT COUNT(*) INTO v_count FROM public.profiles WHERE id = '22222222-2222-2222-2222-222222222222';
    IF v_count <> 0 THEN
        RAISE EXCEPTION 'RLS VIOLATION: User A read User B profile!';
    END IF;

    -- 3.2: Profile own-record read success
    SELECT COUNT(*) INTO v_count FROM public.profiles WHERE id = '11111111-1111-1111-1111-111111111111';
    IF v_count <> 1 THEN
        RAISE EXCEPTION 'RLS ERROR: User A could not read own profile!';
    END IF;

    -- 3.3: Profile cross-user update denial (updates 0 rows under RLS)
    UPDATE public.profiles SET full_name = 'Hacked' WHERE id = '22222222-2222-2222-2222-222222222222';
    GET DIAGNOSTICS v_updated = ROW_COUNT;
    IF v_updated <> 0 THEN
        RAISE EXCEPTION 'RLS VIOLATION: User A updated User B profile!';
    END IF;

    -- 3.4: Document cross-user read denial
    SELECT COUNT(*) INTO v_count FROM public.documents WHERE owner_id = '22222222-2222-2222-2222-222222222222';
    IF v_count <> 0 THEN
        RAISE EXCEPTION 'RLS VIOLATION: User A read User B documents!';
    END IF;

    -- 3.5: Document own-record read success
    SELECT COUNT(*) INTO v_count FROM public.documents WHERE owner_id = '11111111-1111-1111-1111-111111111111';
    IF v_count <> 1 THEN
        RAISE EXCEPTION 'RLS ERROR: User A could not read own document!';
    END IF;

    -- 3.6: Consent cross-user read denial
    SELECT COUNT(*) INTO v_count FROM public.consents WHERE owner_id = '22222222-2222-2222-2222-222222222222';
    IF v_count <> 0 THEN
        RAISE EXCEPTION 'RLS VIOLATION: User A read User B consents!';
    END IF;

    -- 3.7: Consent own-record read success
    SELECT COUNT(*) INTO v_count FROM public.consents WHERE owner_id = '11111111-1111-1111-1111-111111111111';
    IF v_count < 1 THEN
        RAISE EXCEPTION 'RLS ERROR: User A could not read own consents!';
    END IF;

    RAISE NOTICE '[SERVER VERIFIED] Step 3: RLS table policies enforce cross-user read/write isolation under authenticated role.';
END $$;

\echo '[PASS] Step 3: RLS table policies enforce cross-user read/write isolation under authenticated role.'

-- ----------------------------------------------------------------------------
-- STEP 4: FUNCTION PRIVILEGE TESTING (SPECIFIC SQLSTATE ASSERTIONS)
-- ----------------------------------------------------------------------------

-- Test 4.1: verify_consent_authorization execution DENIED to authenticated
DO $$
DECLARE
    v_caught_privilege BOOLEAN := FALSE;
    v_sqlstate TEXT;
    v_res BOOLEAN;
BEGIN
    BEGIN
        v_res := public.verify_consent_authorization(
            'cccccccc-cccc-cccc-cccc-cccccccccccc'::uuid,
            'Dept of Higher Education',
            'profile_field',
            'full_name'
        );
    EXCEPTION WHEN insufficient_privilege THEN
        v_caught_privilege := TRUE;
    END;

    IF NOT v_caught_privilege THEN
        RAISE EXCEPTION 'PRIVILEGE FLAW: verify_consent_authorization did not raise insufficient_privilege (42501) for authenticated!';
    END IF;
END $$;

-- Test 4.2: sync_expired_consents execution DENIED to authenticated
DO $$
DECLARE
    v_caught_privilege BOOLEAN := FALSE;
    v_res INT;
BEGIN
    BEGIN
        v_res := public.sync_expired_consents();
    EXCEPTION WHEN insufficient_privilege THEN
        v_caught_privilege := TRUE;
    END;

    IF NOT v_caught_privilege THEN
        RAISE EXCEPTION 'PRIVILEGE FLAW: sync_expired_consents did not raise insufficient_privilege (42501) for authenticated!';
    END IF;
END $$;

-- Switch to unauthenticated 'anon' role
SET LOCAL ROLE anon;
SET LOCAL "request.jwt.claim.role" = 'anon';
SET LOCAL "request.jwt.claim.sub" = '';

DO $$
DECLARE
    v_caught_privilege BOOLEAN := FALSE;
    v_count INT;
    v_res BOOLEAN;
BEGIN
    -- 4.3: anon cannot read private profile data
    SELECT COUNT(*) INTO v_count FROM public.profiles;
    IF v_count <> 0 THEN
        RAISE EXCEPTION 'RLS VIOLATION: anon role read profiles!';
    END IF;

    -- 4.4: anon can read public application catalogue
    SELECT COUNT(*) INTO v_count FROM public.applications WHERE enabled = TRUE;
    IF v_count < 1 THEN
        RAISE EXCEPTION 'CATALOGUE ERROR: anon role could not read enabled applications!';
    END IF;

    -- 4.5: verify_consent_authorization execution DENIED to anon
    v_caught_privilege := FALSE;
    BEGIN
        v_res := public.verify_consent_authorization(
            'cccccccc-cccc-cccc-cccc-cccccccccccc'::uuid,
            'Dept of Higher Education',
            'profile_field',
            'full_name'
        );
    EXCEPTION WHEN insufficient_privilege THEN
        v_caught_privilege := TRUE;
    END;
    IF NOT v_caught_privilege THEN
        RAISE EXCEPTION 'PRIVILEGE FLAW: verify_consent_authorization did not raise insufficient_privilege (42501) for anon!';
    END IF;

    -- 4.6: record_access_event execution DENIED to anon
    v_caught_privilege := FALSE;
    BEGIN
        PERFORM public.record_access_event(
            '11111111-1111-1111-1111-111111111111'::uuid,
            'Dept of Higher Education',
            NULL, NULL, 'consent_requested', NULL, NULL, 'success', NULL
        );
    EXCEPTION WHEN insufficient_privilege THEN
        v_caught_privilege := TRUE;
    END;
    IF NOT v_caught_privilege THEN
        RAISE EXCEPTION 'PRIVILEGE FLAW: record_access_event did not raise insufficient_privilege (42501) for anon!';
    END IF;
END $$;

-- Switch to privileged 'service_role'
SET LOCAL ROLE service_role;
SET LOCAL "request.jwt.claim.role" = 'service_role';

DO $$
DECLARE
    v_res BOOLEAN;
    v_expired INT;
BEGIN
    -- 4.7: service_role can execute verify_consent_authorization
    v_res := public.verify_consent_authorization(
        'cccccccc-cccc-cccc-cccc-cccccccccccc'::uuid,
        'Dept of Higher Education',
        'profile_field',
        'full_name'
    );
    IF v_res IS NOT TRUE THEN
        RAISE EXCEPTION 'SERVICE_ROLE ERROR: verify_consent_authorization returned unexpected FALSE for valid grant!';
    END IF;

    -- 4.8: service_role can execute sync_expired_consents
    v_expired := public.sync_expired_consents();
    IF v_expired < 1 THEN
        RAISE EXCEPTION 'SERVICE_ROLE ERROR: sync_expired_consents did not update expired consent!';
    END IF;

    RAISE NOTICE '[SERVER VERIFIED] Step 4: Specific SQLSTATE (42501) privilege enforcement verified across anon, authenticated, and service_role.';
END $$;

\echo '[PASS] Step 4: Specific SQLSTATE (42501) privilege enforcement verified across anon, authenticated, and service_role.'

-- ----------------------------------------------------------------------------
-- STEP 5: ACCESS EVENT FORGERY & VALIDATION TESTS (authenticated User A)
-- ----------------------------------------------------------------------------

SET LOCAL ROLE authenticated;
SET LOCAL "request.jwt.claim.sub" = '11111111-1111-1111-1111-111111111111';
SET LOCAL "request.jwt.claim.role" = 'authenticated';

DO $$
DECLARE
    v_caught_exception BOOLEAN;
    v_log_id UUID;
    v_errmsg TEXT;
BEGIN
    -- Test 5.1: Cross-owner event attempt rejected
    v_caught_exception := FALSE;
    BEGIN
        v_log_id := public.record_access_event(
            '22222222-2222-2222-2222-222222222222'::uuid, -- Impersonating User B
            'Dept of Higher Education',
            NULL, NULL, 'consent_requested', NULL, NULL, 'success', NULL
        );
    EXCEPTION WHEN raise_exception THEN
        v_caught_exception := TRUE;
        v_errmsg := SQLERRM;
    END;
    IF NOT v_caught_exception OR v_errmsg NOT LIKE '%Authenticated users can only record events for their own identity%' THEN
        RAISE EXCEPTION 'FORGERY FLAW: Cross-owner log recording was not properly rejected! Err: %', v_errmsg;
    END IF;

    -- Test 5.2: Forged privileged event type rejected
    v_caught_exception := FALSE;
    BEGIN
        v_log_id := public.record_access_event(
            '11111111-1111-1111-1111-111111111111'::uuid,
            'Dept of Higher Education',
            NULL, NULL, 'retrieval_allowed', NULL, NULL, 'success', NULL
        );
    EXCEPTION WHEN raise_exception THEN
        v_caught_exception := TRUE;
        v_errmsg := SQLERRM;
    END;
    IF NOT v_caught_exception OR v_errmsg NOT LIKE '%is privileged and restricted to backend service authorization%' THEN
        RAISE EXCEPTION 'FORGERY FLAW: Privileged retrieval_allowed event was not properly rejected! Err: %', v_errmsg;
    END IF;

    -- Test 5.3: Privileged outcome rejected
    v_caught_exception := FALSE;
    BEGIN
        v_log_id := public.record_access_event(
            '11111111-1111-1111-1111-111111111111'::uuid,
            'Dept of Higher Education',
            NULL, NULL, 'consent_granted', NULL, NULL, 'allowed', NULL
        );
    EXCEPTION WHEN raise_exception THEN
        v_caught_exception := TRUE;
        v_errmsg := SQLERRM;
    END;
    IF NOT v_caught_exception OR v_errmsg NOT LIKE '%Client outcome must be "success" or "failure"%' THEN
        RAISE EXCEPTION 'FORGERY FLAW: Privileged outcome "allowed" was not properly rejected! Err: %', v_errmsg;
    END IF;

    -- Test 5.4: Blank recipient rejected
    v_caught_exception := FALSE;
    BEGIN
        v_log_id := public.record_access_event(
            '11111111-1111-1111-1111-111111111111'::uuid,
            '   ',
            NULL, NULL, 'consent_requested', NULL, NULL, 'success', NULL
        );
    EXCEPTION WHEN raise_exception THEN
        v_caught_exception := TRUE;
        v_errmsg := SQLERRM;
    END;
    IF NOT v_caught_exception OR v_errmsg NOT LIKE '%recipient_id cannot be blank%' THEN
        RAISE EXCEPTION 'VALIDATION FLAW: Blank recipient was not properly rejected! Err: %', v_errmsg;
    END IF;

    -- Test 5.5: Non-owned consent reference rejected
    v_caught_exception := FALSE;
    BEGIN
        v_log_id := public.record_access_event(
            '11111111-1111-1111-1111-111111111111'::uuid,
            'Dept of Higher Education',
            NULL,
            '99999999-0000-0000-0000-000000000000'::uuid,
            'consent_requested', NULL, NULL, 'success', NULL
        );
    EXCEPTION WHEN raise_exception THEN
        v_caught_exception := TRUE;
        v_errmsg := SQLERRM;
    END;
    IF NOT v_caught_exception OR v_errmsg NOT LIKE '%Referenced consent does not belong to the authenticated user%' THEN
        RAISE EXCEPTION 'FORGERY FLAW: Non-owned consent reference was not properly rejected! Err: %', v_errmsg;
    END IF;

    -- Test 5.6: Valid user-generated lifecycle event succeeds
    v_log_id := public.record_access_event(
        '11111111-1111-1111-1111-111111111111'::uuid,
        'Dept of Higher Education',
        'a1111111-1111-1111-1111-111111111111'::uuid,
        'cccccccc-cccc-cccc-cccc-cccccccccccc'::uuid,
        'consent_revoked',
        'profile',
        'full_name',
        'success',
        'Revocation executed by user'
    );
    IF v_log_id IS NULL THEN
        RAISE EXCEPTION 'AUDIT ERROR: Legitimate client lifecycle event was rejected!';
    END IF;

    RAISE NOTICE '[SERVER VERIFIED] Step 5: Audit log event allowlist, parameter checks, and client forgery defenses verified.';
END $$;

\echo '[PASS] Step 5: Audit log event allowlist, parameter checks, and client forgery defenses verified.'

-- ----------------------------------------------------------------------------
-- STEP 6: STORAGE POLICY TESTS (EXPLICIT ASSERTIONS ON ALL 4 OPERATIONS)
-- ----------------------------------------------------------------------------

DO $$
DECLARE
    v_caught_rls BOOLEAN;
    v_count INT;
    v_rows INT;
BEGIN
    -- User A is authenticated
    -- Test 6.1: SELECT cross-owner denial
    SELECT COUNT(*) INTO v_count FROM storage.objects WHERE name = '22222222-2222-2222-2222-222222222222/priya.pdf';
    IF v_count <> 0 THEN
        RAISE EXCEPTION 'STORAGE RLS FLAW: User A read User B storage object!';
    END IF;

    -- Test 6.2: SELECT own-file success
    SELECT COUNT(*) INTO v_count FROM storage.objects WHERE name = '11111111-1111-1111-1111-111111111111/marks.pdf';
    IF v_count <> 1 THEN
        RAISE EXCEPTION 'STORAGE RLS FLAW: User A could not read own storage object!';
    END IF;

    -- Test 6.3: INSERT cross-owner denial (raises RLS policy violation)
    v_caught_rls := FALSE;
    BEGIN
        INSERT INTO storage.objects (id, bucket_id, name, owner)
        VALUES (gen_random_uuid(), 'vault_documents', '22222222-2222-2222-2222-222222222222/stolen.pdf', '11111111-1111-1111-1111-111111111111'::uuid);
    EXCEPTION WHEN insufficient_privilege THEN
        v_caught_rls := TRUE;
    END;
    IF NOT v_caught_rls THEN
        RAISE EXCEPTION 'STORAGE RLS FLAW: User A inserting into User B folder was not rejected by policy!';
    END IF;

    -- Test 6.4: INSERT invalid/nested path denial (subfolder violation)
    v_caught_rls := FALSE;
    BEGIN
        INSERT INTO storage.objects (id, bucket_id, name, owner)
        VALUES (gen_random_uuid(), 'vault_documents', '11111111-1111-1111-1111-111111111111/nested/doc.pdf', '11111111-1111-1111-1111-111111111111'::uuid);
    EXCEPTION WHEN insufficient_privilege THEN
        v_caught_rls := TRUE;
    END;
    IF NOT v_caught_rls THEN
        RAISE EXCEPTION 'STORAGE RLS FLAW: User A inserting into nested directory was not rejected by policy!';
    END IF;

    -- Test 6.5: INSERT valid owner-path success
    INSERT INTO storage.objects (id, bucket_id, name, owner)
    VALUES (gen_random_uuid(), 'vault_documents', '11111111-1111-1111-1111-111111111111/new_upload.pdf', '11111111-1111-1111-1111-111111111111'::uuid);

    -- Test 6.6: UPDATE cross-owner path relocation denial
    v_caught_rls := FALSE;
    BEGIN
        UPDATE storage.objects
        SET name = '22222222-2222-2222-2222-222222222222/relocated.pdf'
        WHERE name = '11111111-1111-1111-1111-111111111111/new_upload.pdf';
    EXCEPTION WHEN insufficient_privilege THEN
        v_caught_rls := TRUE;
    END;
    IF NOT v_caught_rls THEN
        RAISE EXCEPTION 'STORAGE RLS FLAW: User A relocating file to User B folder was not rejected by policy!';
    END IF;

    -- Test 6.7: UPDATE valid permitted owner operation (updating timestamp on own file while keeping valid path)
    UPDATE storage.objects
    SET updated_at = NOW()
    WHERE name = '11111111-1111-1111-1111-111111111111/new_upload.pdf';
    GET DIAGNOSTICS v_rows = ROW_COUNT;
    IF v_rows <> 1 THEN
        RAISE EXCEPTION 'STORAGE RLS FLAW: Permitted owner update failed!';
    END IF;

    -- ------------------------------------------------------------------------
    -- STORAGE DELETE POLICY ASSERTIONS (vault_documents_delete_own)
    -- ------------------------------------------------------------------------

    -- Enable transaction-local permission to evaluate Storage DELETE RLS policy.
    -- Emulates the Supabase Storage API's internal database session state,
    -- allowing the storage.protect_delete() statement trigger to permit policy evaluation.
    EXECUTE 'SET LOCAL storage.allow_delete_query = ''true''';

    -- Test 6.8: DELETE cross-owner denial under User A (0 rows affected under RLS)
    DELETE FROM storage.objects WHERE name = '22222222-2222-2222-2222-222222222222/priya.pdf';
    GET DIAGNOSTICS v_rows = ROW_COUNT;
    IF v_rows <> 0 THEN
        RAISE EXCEPTION 'STORAGE RLS FLAW: User A was able to delete User B storage object (affected % rows)!', v_rows;
    END IF;

    -- Test 6.9: DELETE invalid/unowned root path denial (0 rows affected under RLS)
    DELETE FROM storage.objects WHERE name = 'unauthorized_root_file.pdf';
    GET DIAGNOSTICS v_rows = ROW_COUNT;
    IF v_rows <> 0 THEN
        RAISE EXCEPTION 'STORAGE RLS FLAW: User A was able to delete unowned root object!';
    END IF;

    -- Test 6.10: DELETE nested subfolder path denial (0 rows affected under RLS)
    DELETE FROM storage.objects WHERE name = '11111111-1111-1111-1111-111111111111/nested/file.pdf';
    GET DIAGNOSTICS v_rows = ROW_COUNT;
    IF v_rows <> 0 THEN
        RAISE EXCEPTION 'STORAGE RLS FLAW: User A was able to delete nested-path object violating flat policy!';
    END IF;

    -- Test 6.11: DELETE own-file success under User A (exactly 1 row affected)
    DELETE FROM storage.objects WHERE name = '11111111-1111-1111-1111-111111111111/new_upload.pdf';
    GET DIAGNOSTICS v_rows = ROW_COUNT;
    IF v_rows <> 1 THEN
        RAISE EXCEPTION 'STORAGE RLS FLAW: User A could not delete own storage object (affected % rows, expected 1)!', v_rows;
    END IF;

    -- Verify object was genuinely deleted from the table
    SELECT COUNT(*) INTO v_count FROM storage.objects WHERE name = '11111111-1111-1111-1111-111111111111/new_upload.pdf';
    IF v_count <> 0 THEN
        RAISE EXCEPTION 'STORAGE RLS FLAW: Deleted storage object still exists in storage.objects!';
    END IF;

    RAISE NOTICE '[SERVER VERIFIED] Step 6: User A Storage policy enforcement verified (SELECT, INSERT, UPDATE, DELETE).';
END $$;

-- Switch to User B to verify symmetric cross-owner DELETE rejection
SET LOCAL ROLE authenticated;
SET LOCAL "request.jwt.claim.sub" = '22222222-2222-2222-2222-222222222222';
SET LOCAL "request.jwt.claim.role" = 'authenticated';

DO $$
DECLARE
    v_rows INT;
BEGIN
    EXECUTE 'SET LOCAL storage.allow_delete_query = ''true''';

    -- Test 6.12: User B cannot delete User A's remaining file (0 rows affected under RLS)
    DELETE FROM storage.objects WHERE name = '11111111-1111-1111-1111-111111111111/marks.pdf';
    GET DIAGNOSTICS v_rows = ROW_COUNT;
    IF v_rows <> 0 THEN
        RAISE EXCEPTION 'STORAGE RLS FLAW: User B was able to delete User A storage object (affected % rows)!', v_rows;
    END IF;

    RAISE NOTICE '[SERVER VERIFIED] Step 6: User B cross-owner Storage DELETE denial verified.';
END $$;

\echo '[PASS] Step 6: Storage policy enforcement verified across all operations and identities.'

\echo '======================================================================'
\echo 'ALL MULTI-ROLE SECURITY TESTS COMPLETED SUCCESSFULLY WITH ZERO DEFECTS'
\echo '======================================================================'

-- Clean rollback ensures zero permanent state contamination
ROLLBACK;
