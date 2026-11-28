# Database Schema Documentation — FS-PS04 Unified Identity & Document Vault

## 1. Relational Architecture & Entity-Relationship Model

The FS-PS04 Supabase PostgreSQL database serves as the authoritative, secure persistence foundation for the Unified Digital Identity & Document Vault. It adheres strictly to zero-trust design, least-privilege scoping, relational normalization, referential integrity, and audit immutability.

```mermaid
erDiagram
    auth_users ||--o| profiles : "has identity"
    auth_users ||--o{ documents : "owns private"
    auth_users ||--o{ consent_requests : "receives"
    auth_users ||--o{ consents : "authorizes"
    auth_users ||--o{ access_logs : "audits"

    applications ||--o{ application_requirements : "defines"
    applications ||--o{ consent_requests : "initiates"
    applications ||--o{ consents : "granted for"

    consent_requests ||--o{ consent_request_fields : "specifies"
    consent_requests ||--o{ consent_request_documents : "specifies"

    consent_requests ||--o| consents : "fulfills (quadruple FK)"
    consents ||--o{ consent_fields : "grants (validated scope)"
    consents ||--o{ consent_documents : "grants (validated scope)"
    documents ||--o{ consent_documents : "scoped in"

    consents ||--o{ access_logs : "records access"
```

---

## 2. Comprehensive Table Catalog

### 2.1 `profiles`
Stores master demographic, academic, contact, and residency attributes for the identity owner. Keyed directly to the authenticated user UUID.

| Column | Type | Constraints | Description |
|---|---|---|---|
| `id` | `UUID` | `PRIMARY KEY, REFERENCES auth.users(id) ON DELETE CASCADE` | Identity owner user ID. |
| `full_name` | `TEXT` | `NOT NULL` | Citizen's full legal name. |
| `date_of_birth` | `TEXT` | `NULLABLE` | Date of birth (YYYY-MM-DD or formatted string). |
| `email` | `TEXT` | `NOT NULL` | Contact email address. |
| `phone` | `TEXT` | `NOT NULL` | Contact phone number. |
| `address_line` | `TEXT` | `NULLABLE` | Street address. |
| `city` | `TEXT` | `NULLABLE` | City/town. |
| `state` | `TEXT` | `NULLABLE` | State/province. |
| `postal_code` | `TEXT` | `NULLABLE` | PIN or postal code. |
| `institution` | `TEXT` | `NULLABLE` | College or educational institution. |
| `degree` | `TEXT` | `NULLABLE` | Degree program (e.g., B.Tech, B.Sc). |
| `branch` | `TEXT` | `NULLABLE` | Academic discipline/department. |
| `semester` | `TEXT` | `NULLABLE` | Current semester or academic year. |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | Record creation timestamp. |
| `updated_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | Automatically maintained via trigger. |

---

### 2.2 `documents`
Stores metadata and private storage pointers for identity credentials and supporting verification documents.

| Column | Type | Constraints | Description |
|---|---|---|---|
| `id` | `UUID` | `PRIMARY KEY DEFAULT uuid_generate_v4()` | Document identifier. |
| `owner_id` | `UUID` | `NOT NULL, REFERENCES auth.users(id) ON DELETE CASCADE` | User who uploaded and owns the document. Immutable. |
| `category` | `TEXT` | `NOT NULL CHECK (category IN ('resume', 'student_id', 'transcript', 'income_certificate', 'address_proof', 'other'))` | Document classification. |
| `display_name` | `TEXT` | `NOT NULL` | User-friendly label. |
| `original_filename` | `TEXT` | `NOT NULL` | Uploaded file name. |
| `mime_type` | `TEXT` | `NOT NULL` | Validated MIME type (e.g., application/pdf, image/png). |
| `file_size` | `INTEGER` | `NOT NULL` | File size in bytes (max 10MB). |
| `storage_key` | `TEXT` | `UNIQUE NOT NULL` | Relative path inside private bucket (`{owner_id}/{id}_{filename}`). Immutable. Prefix enforced by trigger. |
| `status` | `TEXT` | `NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'archived', 'deleted'))` | Lifecycle status. |
| `metadata` | `JSONB` | `NOT NULL DEFAULT '{}'::jsonb` | Extensible metadata (file hash, page count, etc.). |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | Upload timestamp. |
| `updated_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | Automatically maintained via trigger. |

**Indexes:**
- `idx_documents_owner ON documents(owner_id)`
- `idx_documents_category ON documents(category)`
- `idx_documents_owner_status ON documents(owner_id, status)`

---

### 2.3 `applications`
Public catalogue of simulated demo opportunities (scholarships, internships, research fellowships).

| Column | Type | Constraints | Description |
|---|---|---|---|
| `id` | `UUID` | `PRIMARY KEY DEFAULT uuid_generate_v4()` | Application unique identifier. |
| `slug` | `TEXT` | `UNIQUE NOT NULL` | URL-safe identifier (e.g., state-merit-scholarship). |
| `name` | `TEXT` | `NOT NULL` | Display title of the application opportunity. |
| `description` | `TEXT` | `NOT NULL` | Purpose and eligibility overview. |
| `recipient_label`| `TEXT` | `NOT NULL` | Organization/department name (e.g., Department of Higher Education). |
| `purpose` | `TEXT` | `NOT NULL` | Formal purpose statement presented during consent. |
| `enabled` | `BOOLEAN` | `NOT NULL DEFAULT TRUE` | Active visibility in the application catalogue. |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | Creation timestamp. |
| `updated_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | Timestamp of last modification. |

---

### 2.4 `application_requirements`
Normalized criteria defining required profile attributes and document categories for an application. Used for readiness checklist calculations and form prefill validation.

| Column | Type | Constraints | Description |
|---|---|---|---|
| `id` | `UUID` | `PRIMARY KEY DEFAULT uuid_generate_v4()` | Requirement ID. |
| `application_id`| `UUID` | `NOT NULL REFERENCES applications(id) ON DELETE CASCADE` | Linked demo application. |
| `requirement_type`| `TEXT` | `NOT NULL CHECK (requirement_type IN ('profile_field', 'document_category'))` | Scope type. |
| `requirement_key` | `TEXT` | `NOT NULL` | Key name (e.g. `institution`, `transcript`). |
| `required` | `BOOLEAN` | `NOT NULL DEFAULT TRUE` | Mandatory (true) or optional (false). |

**Constraints & Indexes:**
- Unique Constraint: `uq_app_requirement UNIQUE (application_id, requirement_type, requirement_key)`
- `idx_app_req_app_id ON application_requirements(application_id)`

---

### 2.5 `consent_requests`
Incoming data requests created by simulated third-party verification portals.

| Column | Type | Constraints | Description |
|---|---|---|---|
| `id` | `UUID` | `PRIMARY KEY DEFAULT uuid_generate_v4()` | Request identifier. |
| `owner_id` | `UUID` | `NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE` | Identity owner requested from. Immutable. |
| `application_id`| `UUID` | `NOT NULL REFERENCES applications(id) ON DELETE CASCADE` | Application initiating request. Immutable. |
| `recipient_id` | `TEXT` | `NOT NULL` | Identifier of simulated verifying organization. Immutable. |
| `purpose` | `TEXT` | `NOT NULL` | Explicit stated reason for requesting data. |
| `status` | `TEXT` | `NOT NULL CHECK (status IN ('pending', 'granted', 'denied', 'cancelled')) DEFAULT 'pending'` | Workflow status. Trigger prevents changes once in terminal status. |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | Request creation timestamp. |
| `updated_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | Timestamp of last status change. |

**Constraints:**
- Composite Unique: `uq_consent_requests_quadruple UNIQUE (id, owner_id, application_id, recipient_id)`

**Child Tables:**
- `consent_request_fields (id, request_id, field_key)`
- `consent_request_documents (id, request_id, document_category)`

---

### 2.6 `consents`
Authoritative permission grants issued by the user. An active record authorizes specific field and document retrieval.

| Column | Type | Constraints | Description |
|---|---|---|---|
| `id` | `UUID` | `PRIMARY KEY DEFAULT uuid_generate_v4()` | Consent identifier. |
| `owner_id` | `UUID` | `NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE` | Identity owner granting consent. Immutable. |
| `application_id`| `UUID` | `NOT NULL REFERENCES applications(id) ON DELETE CASCADE` | Linked application. Immutable. |
| `recipient_id` | `TEXT` | `NOT NULL` | Authorized recipient organization. Immutable. |
| `consent_request_id` | `UUID` | `NOT NULL` | Parent consent request. Immutable. |
| `purpose` | `TEXT` | `NOT NULL` | Stated purpose acknowledged by the user. |
| `status` | `TEXT` | `NOT NULL CHECK (status IN ('active', 'revoked', 'expired')) DEFAULT 'active'` | Authorization status. Permanent revocation enforced by trigger. |
| `granted_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | Moment user confirmed grant. Immutable. |
| `expires_at` | `TIMESTAMPTZ` | `NULLABLE` | Optional expiry timestamp. |
| `revoked_at` | `TIMESTAMPTZ` | `NULLABLE` | Exact timestamp when revoked by user. Once set, cannot be reset. |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | Record creation timestamp. |
| `updated_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | Record modification timestamp. |

**Constraints & Integrity:**
- Composite Foreign Key: `fk_consents_request_consistency FOREIGN KEY (consent_request_id, owner_id, application_id, recipient_id) REFERENCES consent_requests(id, owner_id, application_id, recipient_id) ON DELETE CASCADE`
  *(Ensures mathematical identity consistency between the request and the granted consent).*

**Child Scopes:**
- `consent_fields (id, consent_id, field_key)`: Verified by trigger `validate_consent_field_scope`.
- `consent_documents (id, consent_id, document_id)`: Verified by trigger `validate_consent_document_scope`.

---

### 2.7 `access_logs`
Append-only, tamper-resistant audit trail recording all consent lifecycle decisions, retrieval attempts, authorization evaluations, and revocations.

| Column | Type | Constraints | Description |
|---|---|---|---|
| `id` | `UUID` | `PRIMARY KEY DEFAULT uuid_generate_v4()` | Audit record identifier. |
| `owner_id` | `UUID` | `NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE` | User whose data was accessed/acted upon. |
| `recipient_id` | `TEXT` | `NOT NULL` | Requesting or accessing client identity. |
| `application_id`| `UUID` | `NULLABLE REFERENCES applications(id) ON DELETE SET NULL` | Opportunity context. |
| `consent_id` | `UUID` | `NULLABLE REFERENCES consents(id) ON DELETE SET NULL` | Associated consent grant. |
| `event_type` | `TEXT` | `NOT NULL CHECK (event_type IN ('consent_requested', 'consent_granted', 'consent_denied', 'retrieval_attempted', 'retrieval_allowed', 'retrieval_denied', 'consent_revoked', 'consent_expired'))` | Action type. |
| `resource_type` | `TEXT` | `NULLABLE` | Resource class (`profile`, `document`). |
| `resource_id` | `TEXT` | `NULLABLE` | Target identifier (field name or document UUID). |
| `outcome` | `TEXT` | `NOT NULL CHECK (outcome IN ('success', 'failure', 'allowed', 'denied'))` | Decision outcome. |
| `reason` | `TEXT` | `NULLABLE` | Context or denial explanation (e.g. `consent_revoked`). |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | Immutable event timestamp. |

**Security Controls:**
- Direct client `INSERT` is revoked.
- Trigger `trg_prevent_access_logs_mutation` blocks all `UPDATE` or `DELETE` attempts at the engine level.
- Privileged events written exclusively via backend authorization service or restricted `record_access_event()` function.

---

## 3. Database Triggers & Helper Functions

1. **`update_updated_at_column()`**:
   Maintains `updated_at` automatically on `profiles`, `documents`, `applications`, `consent_requests`, and `consents`.

2. **`prevent_access_logs_mutation()`**:
   Enforces table-level immutability on `access_logs` by raising an exception `BEFORE UPDATE OR DELETE`.

3. **`validate_consent_request_lifecycle()`**:
   Prevents modifying `owner_id`, `application_id`, `recipient_id` and blocks modifying terminal statuses (`granted`, `denied`, `cancelled`).

4. **`validate_consent_lifecycle()`**:
   Enforces permanent revocation (cannot un-revoke), prevents modifying core parameters, and ensures consent is created only for `status = 'granted'` requests.

5. **`validate_consent_field_scope()` & `validate_consent_document_scope()`**:
   Ensures granted fields and documents were explicitly requested in the originating consent request and belong to the consent owner.

6. **`validate_document_integrity()`**:
   Locks `owner_id` and `storage_key` as immutable and validates owner UUID path prefix.

7. **`record_access_event()`**:
   Restricted function preventing client fabrication of privileged retrieval logs.

8. **`verify_consent_authorization()`**:
   Authoritative SQL evaluator checking consent existence, recipient context, active status, unrevoked state, unexpired timestamp, parent request 'granted' status, and granted scope membership.
