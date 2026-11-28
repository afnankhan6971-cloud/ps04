# Supabase Setup & Migration Guide — FS-PS04

This guide provides instructions for configuring Supabase, running the versioned SQL migrations, and verifying the secure database foundation for **FS-PS04: Unified Digital Identity & Document Vault**.

---

## 1. Prerequisites

You can execute these migrations against either:
- A **Supabase Cloud** project (free tier at [supabase.com](https://supabase.com)).
- A **Local Supabase** instance via the Supabase CLI (`supabase start`).
- Any standard **PostgreSQL 14+** instance.

---

## 2. Configuration & Environment Setup

Obtain your project credentials from the Supabase Dashboard:
- `Project URL` (e.g. `https://xyzcompany.supabase.co`)
- `anon public` API key
- `service_role secret` API key

Update your `.env` file at the root of the project:

```bash
# Server Configuration
PORT=5001
NODE_ENV=development
CORS_ORIGIN=http://localhost:5173
JWT_SECRET=demo-super-secret-jwt-key-24hr-hackathon-fs-ps04
STORAGE_DIR=./vault_storage

# Supabase Database & Storage Foundation
SUPABASE_URL=https://<your-project-ref>.supabase.co
SUPABASE_ANON_KEY=eyJhbGciOi...
SUPABASE_SERVICE_ROLE_KEY=eyJhbGciOi...

# Client Configuration
VITE_API_BASE_URL=http://localhost:5001/api
VITE_SUPABASE_URL=https://<your-project-ref>.supabase.co
VITE_SUPABASE_ANON_KEY=eyJhbGciOi...
```

---

## 3. Migration Sequence & Execution

The database foundation is split into eight versioned, non-destructive SQL migrations and one seed script. They must be executed in exact numerical order.

### Migration Files Catalog:
1. `supabase/migrations/001_initial_schema.sql`: Base relational tables, primary keys, checks, and initial indexes.
2. `supabase/migrations/002_enhance_schema_and_constraints.sql`: Adds `status` and `metadata` to documents, `updated_at` triggers, `access_logs` immutability trigger, foreign keys to `auth.users`, and consent expiry helper functions.
3. `supabase/migrations/003_row_level_security.sql`: Enables RLS on all 11 tables and creates zero-trust security policies.
4. `supabase/migrations/004_private_storage_setup.sql`: Creates the private `vault_documents` bucket and path-scoped storage RLS policies.
5. `supabase/migrations/005_security_hardening.sql`: Implements composite foreign keys for consent-request consistency, lifecycle state-machine triggers, scope containment triggers, and document path immutability.
6. `supabase/migrations/006_final_security_review_fixes.sql`: Implements fixed safe `search_path` on all functions, restricts `verify_consent_authorization` execution to `service_role`, enforces strict allowlists on `record_access_event`, locks terminal request scopes, permanently freezes revoked consent records, and hardens storage policies across SELECT, INSERT, UPDATE, and DELETE.
7. `supabase/migrations/007_final_privilege_and_scope_hardening.sql`: Hardens function privileges, revokes PUBLIC execution from maintenance/trigger functions, adds `FOR SHARE` concurrency locking on scope validation, locks granted scopes against UPDATE/DELETE, and strengthens authorization evaluator verification.
8. `supabase/migrations/008_fix_volatility_and_rls_context.sql`: Corrects `is_consent_active` volatility from IMMUTABLE to STABLE and establishes explicit table-level grants enabling standard roles to evaluate RLS filters.
9. `supabase/seed.sql`: Idempotent seed data for demo applications (Scholarship, FinTech Internship, Health Fellowship) and their criteria.

---

### Execution Methods

#### Method A: Via Supabase Dashboard (Web SQL Editor)
Execute files `001` through `008` followed by `seed.sql` in numerical order.

#### Method B: Via Supabase CLI
```bash
supabase link --project-ref <your-project-ref>
supabase db push
supabase db execute --file ./supabase/seed.sql
```

#### Method C: Via psql CLI
```bash
export PGDATABASE_URL="postgresql://postgres:[YOUR-PASSWORD]@db.[YOUR-PROJECT-REF].supabase.co:5432/postgres"

for file in supabase/migrations/*.sql; do
    psql "$PGDATABASE_URL" -f "$file"
done
psql "$PGDATABASE_URL" -f supabase/seed.sql
```

---

## 4. Running the Multi-Role Security Test Suite

The test script [`supabase/tests/security_audit_test.sql`](file:///Users/afnankhan/Downloads/ps04/supabase/tests/security_audit_test.sql) is designed to run against:
1. **Supabase-Compatible Environments** (Supabase Cloud or Local Supabase CLI): Respects native `auth.uid()`, `auth.role()`, and `storage.foldername()`.
2. **Standalone PostgreSQL Environments** (PostgreSQL 14+): Conditionally sets up non-destructive mock helpers if they do not exist.

### Execution Command:
```bash
psql "$PGDATABASE_URL" -f supabase/tests/security_audit_test.sql
```

### What It Tests Under Restricted Roles:
- **Fixture Lifecycle**: Inserts consent request as `pending`, populates requested scopes, transitions request to `granted`, and creates active/revoked/expired consent grants.
- **Role `authenticated` (User A)**: Verifies User A cannot read or modify User B's profile, documents, consents, or storage files.
- **Specific Privilege Checks (`SQLSTATE 42501`)**: Asserts that `authenticated` calling `verify_consent_authorization` or `sync_expired_consents` raises `insufficient_privilege`.
- **Role `anon`**: Verifies anonymous users cannot read private user data or execute RPC functions, but can read the public application catalogue.
- **Role `service_role`**: Verifies backend authorization and maintenance routines execute successfully.
- **Audit Event Forgery**: Verifies that client attempts to record cross-owner events, privileged retrieval events, or privileged outcomes (`allowed`) are rejected.
- **Storage Policies**: Verifies SELECT cross-owner denial, own-file read success, INSERT cross-owner denial, path traversal denial, valid upload success, UPDATE path relocation denial, valid owner metadata update, and DELETE cross-owner denial.
- **Safety**: Completely enclosed in a self-reversing transaction (`ROLLBACK;`).
