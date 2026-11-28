# Security Model & Threat Assessment — FS-PS04

## 1. Zero-Trust Architecture & Principles

The security model of FS-PS04 is architected to protect personal identity data and private documents according to zero-trust principles:

1. **Zero Client Trust**: All user identifiers, consent IDs, requested scopes, and document IDs received from client applications are treated as untrusted user input and verified server-side.
2. **Identity-Bound Ownership**: Data ownership is derived exclusively from the cryptographically verified JWT token (`auth.uid()`), never from payload parameters or URL query strings.
3. **Defense in Depth**: Security boundaries are enforced simultaneously at multiple layers:
   - **PostgreSQL Referential Integrity & Composite Foreign Keys**: Enforces that child consent grants cannot reference mismatched owners, applications, or recipients (`fk_consents_request_consistency`).
   - **PostgreSQL Row Level Security (RLS)**: Enforces table-level access policies directly in the database engine.
   - **Database Triggers**: Guarantees audit log immutability, scope containment, request scope immutability in terminal states, and permanent revocation freezing.
   - **Storage Engine RLS & Path Sandboxing**: Enforces uniform path-based access policies directly on storage objects across `SELECT`, `INSERT`, `UPDATE`, and `DELETE`.
   - **Express API Authorization Layer**: Authoritative server validation of recipient context, active non-revoked consent, non-expired status, and exact granted scopes.
4. **Least Privilege**: Third-party verification portals can retrieve only the specific fields and documents explicitly approved by the user during consent review.
5. **Private Vault Isolation**: Supporting documents reside in a non-public storage bucket with opaque UUID keys. Direct public URLs are never generated.
6. **Immediate Revocation**: Revoking consent immediately terminates third-party access rights. Any subsequent retrieval attempt results in HTTP 403 Forbidden.

---

## 2. Row Level Security (RLS) Policy Specifications

Every table in the database has Row Level Security enabled. The following policy matrix governs all database interactions:

| Table | Operation | Allowed Roles | Policy Predicate / Rationale |
|---|---|---|---|
| `profiles` | `SELECT` | `authenticated` | `auth.uid() = id`<br>Users can only view their own identity profile. |
| `profiles` | `INSERT` | `authenticated` | `WITH CHECK (auth.uid() = id)`<br>Users can only create a profile with their own auth UUID. |
| `profiles` | `UPDATE` | `authenticated` | `USING (auth.uid() = id) WITH CHECK (auth.uid() = id)`<br>Users can only update their own profile. |
| `profiles` | `DELETE` | `authenticated` | `USING (auth.uid() = id)`<br>Users can only delete their own profile. |
| `documents` | `SELECT` | `authenticated` | `auth.uid() = owner_id`<br>Document metadata is strictly isolated to the uploader. |
| `documents` | `INSERT` | `authenticated` | `WITH CHECK (auth.uid() = owner_id)`<br>Users can only register metadata for documents they own. |
| `documents` | `UPDATE` | `authenticated` | `USING (auth.uid() = owner_id) WITH CHECK (auth.uid() = owner_id)`<br>Users can only modify their own document metadata. `owner_id` and `storage_key` are locked immutable by trigger. |
| `documents` | `DELETE` | `authenticated` | `USING (auth.uid() = owner_id)`<br>Users can only delete their own document metadata. |
| `applications` | `SELECT` | `authenticated, anon` | `enabled = TRUE`<br>Public catalogue of enabled applications. |
| `applications` | `MUTATE` | `none (service_role only)` | No policies exist for authenticated/anon roles. Ordinary users cannot alter catalogue opportunities. |
| `application_requirements` | `SELECT` | `authenticated, anon` | `EXISTS (SELECT 1 FROM applications a WHERE a.id = application_requirements.application_id AND a.enabled = TRUE)`<br>Read-only requirement criteria for visible applications. |
| `application_requirements` | `MUTATE` | `none (service_role only)` | No policies exist for authenticated/anon roles. |
| `consent_requests` | `SELECT` | `authenticated` | `auth.uid() = owner_id`<br>Users can only inspect requests addressed to them. |
| `consent_requests` | `INSERT` | `authenticated` | `WITH CHECK (auth.uid() = owner_id)`<br>Requests are bound to the authenticated owner. |
| `consent_requests` | `UPDATE` | `authenticated` | `USING (auth.uid() = owner_id) WITH CHECK (auth.uid() = owner_id)`<br>Owner can update status. Trigger blocks modifying terminal states. |
| `consent_requests` | `DELETE` | `authenticated` | `USING (auth.uid() = owner_id)`<br>Owner can delete their own requests. |
| `consent_request_fields` | `SELECT` | `authenticated` | `EXISTS (SELECT 1 FROM consent_requests cr WHERE cr.id = request_id AND cr.owner_id = auth.uid())` |
| `consent_request_fields` | `INSERT/DELETE` | `authenticated` | `EXISTS (SELECT 1 FROM consent_requests cr WHERE cr.id = request_id AND cr.owner_id = auth.uid() AND cr.status = 'pending')`<br>**Terminal Immutability**: Scope cannot be altered once request reaches terminal status. |
| `consent_request_documents` | `SELECT` | `authenticated` | `EXISTS (SELECT 1 FROM consent_requests cr WHERE cr.id = request_id AND cr.owner_id = auth.uid())` |
| `consent_request_documents` | `INSERT/DELETE` | `authenticated` | `EXISTS (SELECT 1 FROM consent_requests cr WHERE cr.id = request_id AND cr.owner_id = auth.uid() AND cr.status = 'pending')`<br>**Terminal Immutability**: Scope cannot be altered once request reaches terminal status. |
| `consents` | `SELECT` | `authenticated` | `auth.uid() = owner_id`<br>Users can only view their own consent grants. |
| `consents` | `INSERT` | `authenticated` | `WITH CHECK (auth.uid() = owner_id)`<br>Composite FK ensures matching owner, app, recipient with request. Trigger requires request status 'granted'. |
| `consents` | `UPDATE` | `authenticated` | `USING (auth.uid() = owner_id) WITH CHECK (auth.uid() = owner_id)`<br>Owner can revoke consent. Trigger prevents modifying core parameters and permanently blocks un-revoking. |
| `consents` | `DELETE` | `none` | Consents are preserved for historical audit; they cannot be deleted by users. |
| `consent_fields` | `SELECT/INSERT` | `authenticated` | `EXISTS (SELECT 1 FROM consents c WHERE c.id = consent_id AND c.owner_id = auth.uid())`<br>Trigger enforces that field was explicitly requested in originating request. No UPDATE/DELETE. |
| `consent_documents` | `SELECT` | `authenticated` | `EXISTS (SELECT 1 FROM consents c WHERE c.id = consent_id AND c.owner_id = auth.uid())`<br>Users can view documents linked to their consents. |
| `consent_documents` | `INSERT` | `authenticated` | **Cross-User & Scope Protection**: Verified by both RLS and Trigger. Document must belong to `auth.uid()`, be `status = 'active'`, and its category must match the originating request. |
| `access_logs` | `SELECT` | `authenticated` | `auth.uid() = owner_id`<br>Users can view audit events pertaining to their account. |
| `access_logs` | `INSERT` | `none (service_role / function only)` | **Authenticity Hardening**: Direct client INSERT is revoked. Privileged retrieval events can only be written by backend authorization service. User lifecycle events route through restricted `record_access_event()` function. |
| `access_logs` | `UPDATE/DELETE` | `none` | **Immutable Audit Trail**: No policies exist for update or delete. Database trigger additionally blocks all update/delete mutations. |

---

## 3. Storage Security Architecture

Private document files are stored in a dedicated Supabase Storage bucket named `vault_documents`.

1. **Bucket Configuration**:
   - `public = FALSE`: Direct URL downloads are blocked by the storage gateway.
   - `file_size_limit = 10485760`: Max 10MB per document object.
   - `allowed_mime_types = ['application/pdf', 'image/png', 'image/jpeg', 'image/jpg']`: Restricts uploaded files to supported document formats.
2. **Uniform Operation Hardening (`SELECT`, `INSERT`, `UPDATE`, `DELETE`)**:
   - Files are organized strictly as `{user_id}/{document_id}_{original_filename}`.
   - Storage RLS validates `(storage.foldername(name))[1] = auth.uid()::text AND (storage.foldername(name))[2] IS NULL`.
   - Name pattern regex: `name ~ ('^' || auth.uid()::text || '/[a-zA-Z0-9_\.\-]+$')` strictly preventing directory traversal or subfolder evasion across all 4 operations.
   - `UPDATE` validates both `USING` and `WITH CHECK` clauses to prevent path relocation.

---

## 4. Threat Model & Mitigations Matrix

| Threat ID | Threat Description | Attack Vector | Mitigation Strategy |
|---|---|---|---|
| **TH-01** | Insecure Direct Object Reference (IDOR) on Documents | Attacker changes `documentId` in GET request to access another user's file. | Storage RLS requires `{auth.uid()}` folder match; table RLS requires `owner_id = auth.uid()`. Backend API verifies ownership before streaming. |
| **TH-02** | Forged Consent Bearer Attacks | Third-party attempts retrieval using guessable or stolen consent ID. | The backend and database function `verify_consent_authorization` verify recipient match, active status, unrevoked state, unexpired timestamp, and parent request 'granted' status. |
| **TH-03** | Scope Creep / Over-Retrieval | Third-party requests fields or documents outside user's approved selection. | Retrieval endpoints check against normalized child records (`consent_fields`, `consent_documents`). Triggers block granting unrequested fields or documents. |
| **TH-04** | Stale Access Post-Revocation | Third-party retrieves cached or active tokens after user revokes access. | Revocation status is checked synchronously in the database on every retrieval request. Permanent revocation trigger blocks un-revoking or altering revoked records. |
| **TH-05** | Cross-User Document Grafting | Attacker links another user's document ID into their own consent record. | RLS policy and trigger `validate_consent_document_scope` verify that `d.owner_id = c.owner_id = auth.uid()`. |
| **TH-06** | Audit Trail Tampering / Forgery | Malicious user attempts to delete records or fabricate fake third-party access events. | Direct client INSERT is revoked. Privileged event types and outcomes are blocked from client callers via allowlist in `record_access_event()`. Immutability trigger raises exception on UPDATE/DELETE. |
| **TH-07** | Mismatched Consent/Request Grafting | Attacker crafts a consent pointing to a different application or recipient than requested. | Composite foreign key `(consent_request_id, owner_id, application_id, recipient_id) REFERENCES consent_requests(...)` enforces mathematical identity consistency. |
| **TH-08** | Storage Path Traversal | Malicious user uploads files with paths like `../` to evade folder boundaries. | Storage policy regex `^<uid>/[a-zA-Z0-9_\.\-]+$` and folder depth checks strictly limit file placement across all 4 CRUD operations. |
| **TH-09** | Terminal Request Scope Tampering | Attacker adds/removes requested fields on an already granted or denied request. | Trigger `validate_consent_request_scope_mutability` and RLS check `cr.status = 'pending'` block modifications on terminal requests. |
| **TH-10** | Authorization Oracle Probing | Attacker calls `verify_consent_authorization` directly via client RPC to probe other users' consents. | Execution permissions revoked from `PUBLIC`, `anon`, and `authenticated`; granted strictly to `service_role`. Safe regex prevents fatal UUID cast errors. |

---

## 5. Function Privilege Matrix (Finding 7)

| Function | Execution Mode | Fixed `search_path` | Granted Roles | Revoked Roles | Sensitive Data Accessed | RLS Bypass Risk & Mitigation |
|---|---|---|---|---|---|---|
| `verify_consent_authorization` | `SECURITY DEFINER` | `pg_catalog, public, pg_temp` | `service_role` | `PUBLIC, anon, authenticated` | `consents`, `consent_requests`, `consent_fields`, `consent_documents`, `documents` | **High without role restriction**: Execution strictly revoked from client roles; callable only by backend `service_role`. Schema-qualified queries. Safe UUID regex prevents cast attacks. |
| `record_access_event` | `SECURITY DEFINER` | `pg_catalog, public, pg_temp` | `authenticated, service_role` | `PUBLIC, anon` | `access_logs`, `consents` | **Medium**: When called by `authenticated`, enforces `owner_id = auth.uid()`, strictly allowlists event types (`consent_requested`, `consent_granted`, `consent_denied`, `consent_revoked`), allowlists outcomes (`success`, `failure`), and verifies `consent_id` ownership. |
| `validate_consent_request_scope_mutability` | `SECURITY INVOKER` | `pg_catalog, public` | Trigger execution | N/A | `consent_requests` | None (trigger on child tables). Blocks scope changes on terminal requests. |
| `validate_consent_lifecycle` | `SECURITY INVOKER` | `pg_catalog, public` | Trigger execution | N/A | `consent_requests` | None (trigger on `consents`). Blocks modifying terminal revocation or core grant parameters. |
| `validate_consent_request_lifecycle` | `SECURITY INVOKER` | `pg_catalog, public` | Trigger execution | N/A | None | None (trigger on `consent_requests`). Blocks modifying terminal request states. |
| `validate_consent_field_scope` | `SECURITY INVOKER` | `pg_catalog, public` | Trigger execution | N/A | `consents`, `consent_request_fields` | None (trigger on `consent_fields`). Rejects unrequested fields. |
| `validate_consent_document_scope` | `SECURITY INVOKER` | `pg_catalog, public` | Trigger execution | N/A | `consents`, `documents`, `consent_request_documents` | None (trigger on `consent_documents`). Rejects unrequested categories or cross-user docs. |
| `validate_document_integrity` | `SECURITY INVOKER` | `pg_catalog, public` | Trigger execution | N/A | None | None (trigger on `documents`). Enforces immutable `owner_id`, `storage_key`, and path prefix. |
| `prevent_access_logs_mutation` | `SECURITY INVOKER` | `pg_catalog` | Trigger execution | N/A | None | None (trigger on `access_logs`). Blocks UPDATE/DELETE. |
| `update_updated_at_column` | `SECURITY INVOKER` | `pg_catalog, public` | Trigger execution | N/A | None | None (trigger). Sets `updated_at = NOW()`. |
| `is_consent_active` | `SECURITY INVOKER` (IMMUTABLE) | `pg_catalog, public` | `authenticated, service_role` | N/A | None (evaluates passed record) | None (pure function). |
| `sync_expired_consents` | `SECURITY INVOKER` | `pg_catalog, public` | `service_role` | `PUBLIC, anon, authenticated` | `consents` | None (maintenance function; updates expired rows). |

---

## 6. Security Audit Findings: Before vs. After Phase 1.2

| Area | Before Hardening (Phase 1.1) | After Hardening (Migration 006) |
|---|---|---|
| **Evaluator search_path & Role Restriction** | `verify_consent_authorization` lacked fixed `search_path` and was callable by any authenticated user as an oracle. | **`SET search_path = pg_catalog, public, pg_temp;`** added. Execution **revoked from `PUBLIC`, `anon`, `authenticated`**; granted only to `service_role`. Safe regex prevents fatal UUID cast errors. |
| **Audit Event Authenticity** | Blocked specific retrieval events via denylist, but client could submit arbitrary event types or privileged outcomes (`allowed`). | **Strict Allowlist**: Client can only submit `consent_requested`, `consent_granted`, `consent_denied`, `consent_revoked` with outcomes `success` or `failure`. Privileged retrieval logs are strictly reserved for `service_role`. |
| **Terminal Request Scope Immutability** | `consent_request_fields` and `consent_request_documents` could be modified after request was granted/denied. | **Trigger `validate_consent_request_scope_mutability` & RLS update**: Any INSERT, UPDATE, or DELETE on scope tables requires `cr.status = 'pending'`. |
| **Revoked Consent Immutability** | Revocation blocked reactivation, but other fields (e.g. `purpose`) could still theoretically be modified on revoked rows. | **Total Immutability**: Any UPDATE on a row where `status = 'revoked'` or `revoked_at IS NOT NULL` is unconditionally rejected by trigger. |
| **Storage Policy Consistency** | Only `INSERT` was hardened with regex and depth validation; `SELECT`, `UPDATE`, and `DELETE` had looser folder checks. | **Uniform Hardening**: All 4 operations (`SELECT`, `INSERT`, `UPDATE`, `DELETE`) enforce exact owner prefix `^<uid>/[a-zA-Z0-9_\.\-]+$` and `(storage.foldername(name))[2] IS NULL`. |

---

## 7. Phase 1.2 Limitations & Boundaries

1. **Authentication Migration**: Auth migration to Supabase Auth client sessions is deferred to Phase 2 to avoid disrupting local Express JWT server development.
2. **Third-Party Identity Authentication**: Verifier identity is simulated via `recipient_id`. Mutual TLS or signed OAuth2 assertion for real external verifiers remains out of scope for the demo MVP.
3. **Execution Boundary**: All migrations and logic checks were executed in local SQL logic test harnesses; remote migrations against Supabase Cloud have not been triggered.
4. **Revocation Boundary**: Revocation guarantees that future platform-mediated retrieval is denied with HTTP 403; it cannot erase data or documents previously downloaded by an external verifier.
