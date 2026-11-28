-- FS-PS04: Unified Digital Identity & Document Vault
-- Migration 008: Correct Function Volatility & Role Execution Context
-- Addresses:
--   1. Corrects volatility classification of public.is_consent_active() from IMMUTABLE to STABLE.
--      (The function relies on NOW() for timestamp expiration checking, requiring STABLE evaluation).
--   2. Explicitly configures schema and table-level privileges for standard Supabase roles
--      (anon, authenticated, service_role) ensuring RLS policy evaluation functions properly.

-- ============================================================================
-- 1. FUNCTION VOLATILITY CORRECTION
-- ============================================================================

CREATE OR REPLACE FUNCTION public.is_consent_active(consent_row public.consents)
RETURNS BOOLEAN
LANGUAGE plpgsql
STABLE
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
-- 2. SCHEMA & TABLE PRIVILEGES FOR RLS EVALUATION
-- ============================================================================

-- In PostgreSQL, Row Level Security is evaluated only after table-level privilege checks succeed.
-- To allow RLS policies to govern granular row filtering, standard roles must possess table grants.

DO $$
BEGIN
    -- Ensure roles exist (standard in Supabase; conditional check prevents failure in test harnesses)
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
        GRANT USAGE ON SCHEMA public TO anon;
        GRANT SELECT ON public.applications TO anon;
        GRANT SELECT ON public.application_requirements TO anon;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
        GRANT USAGE ON SCHEMA public TO authenticated;
        -- Table-level grants enable RLS policy enforcement
        GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO authenticated;
        -- Exclude direct mutation on immutable tables at privilege level as defense-in-depth
        REVOKE INSERT, UPDATE, DELETE ON public.access_logs FROM authenticated;
        REVOKE INSERT, UPDATE, DELETE ON public.applications FROM authenticated;
        REVOKE INSERT, UPDATE, DELETE ON public.application_requirements FROM authenticated;
        REVOKE UPDATE, DELETE ON public.consent_fields FROM authenticated;
        REVOKE UPDATE, DELETE ON public.consent_documents FROM authenticated;
        REVOKE DELETE ON public.consents FROM authenticated;
        -- Sequence usage for UUID / ID generation where applicable
        GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO authenticated;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'service_role') THEN
        GRANT USAGE ON SCHEMA public TO service_role;
        GRANT ALL ON ALL TABLES IN SCHEMA public TO service_role;
        GRANT ALL ON ALL SEQUENCES IN SCHEMA public TO service_role;
    END IF;
END $$;
