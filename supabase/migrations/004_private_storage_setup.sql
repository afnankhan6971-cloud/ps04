-- FS-PS04: Unified Digital Identity & Document Vault
-- Migration 004: Private Document Storage Foundation

-- 1. Create Private Vault Storage Bucket
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'storage' AND table_name = 'buckets') THEN
        INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
        VALUES (
            'vault_documents',
            'vault_documents',
            FALSE, -- Strictly private: No public URLs
            10485760, -- 10MB limit per document
            ARRAY['application/pdf', 'image/png', 'image/jpeg', 'image/jpg']::text[]
        )
        ON CONFLICT (id) DO UPDATE SET
            public = FALSE,
            file_size_limit = 10485760,
            allowed_mime_types = ARRAY['application/pdf', 'image/png', 'image/jpeg', 'image/jpg']::text[];
    END IF;
END $$;

-- 2. Storage Objects Row Level Security Policies
-- Folder naming convention: {owner_user_id}/{document_id}_{original_filename}
-- The first folder segment represents the authenticated user's UUID.

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'storage' AND table_name = 'objects') THEN
        -- Supabase-managed storage.objects already has Row Level Security enabled by default.
        -- Migration runner role (postgres) does not own storage.objects (owned by supabase_storage_admin),
        -- so the migration must not attempt ALTER TABLE on this platform-owned table.

        -- Drop existing policies if already defined
        DROP POLICY IF EXISTS "vault_documents_select_own" ON storage.objects;
        DROP POLICY IF EXISTS "vault_documents_insert_own" ON storage.objects;
        DROP POLICY IF EXISTS "vault_documents_update_own" ON storage.objects;
        DROP POLICY IF EXISTS "vault_documents_delete_own" ON storage.objects;

        -- Read policy: Users can only read objects in their own user directory
        CREATE POLICY "vault_documents_select_own"
            ON storage.objects FOR SELECT
            TO authenticated
            USING (
                bucket_id = 'vault_documents'
                AND (storage.foldername(name))[1] = auth.uid()::text
            );

        -- Upload policy: Users can only upload objects into their own user directory
        CREATE POLICY "vault_documents_insert_own"
            ON storage.objects FOR INSERT
            TO authenticated
            WITH CHECK (
                bucket_id = 'vault_documents'
                AND (storage.foldername(name))[1] = auth.uid()::text
            );

        -- Update policy: Users can only update objects in their own user directory
        CREATE POLICY "vault_documents_update_own"
            ON storage.objects FOR UPDATE
            TO authenticated
            USING (
                bucket_id = 'vault_documents'
                AND (storage.foldername(name))[1] = auth.uid()::text
            )
            WITH CHECK (
                bucket_id = 'vault_documents'
                AND (storage.foldername(name))[1] = auth.uid()::text
            );

        -- Delete policy: Users can only delete objects in their own user directory
        CREATE POLICY "vault_documents_delete_own"
            ON storage.objects FOR DELETE
            TO authenticated
            USING (
                bucket_id = 'vault_documents'
                AND (storage.foldername(name))[1] = auth.uid()::text
            );
    END IF;
END $$;
