# Comprehensive Function Privilege Audit Matrix — FS-PS04

## 1. Executive Summary

This document presents the authoritative function privilege audit for all PostgreSQL database routines across migrations `001` through `008`.

In Supabase, any function defined in the `public` schema is exposed to the PostgREST API as an RPC endpoint (`/rest/v1/rpc/<function_name>`) by default if execution permissions are granted to `PUBLIC`, `anon`, or `authenticated`. To prevent unauthenticated or unauthorized clients from abusing functions as authorization oracles, executing arbitrary code, or mutating database state outside RLS, execution privileges have been explicitly revoked from `PUBLIC` and granted strictly on a least-privilege basis.

---

## 2. Complete Function Privilege Audit Matrix

| Function Name & Signature | Volatility & Security Context | Fixed `search_path` | Granted Roles | Revoked Roles | Direct PostgREST RPC Accessible? | Sensitive Data Accessed | Privilege Justification & Security Rationale |
|---|---|---|---|---|---|---|---|
| `verify_consent_authorization(UUID, TEXT, TEXT, TEXT)` | `STABLE` (`SECURITY DEFINER`) | `pg_catalog, public, pg_temp` | `service_role` | `PUBLIC`, `anon`, `authenticated` | **NO (Blocked)** | `consents`, `consent_requests`, `consent_fields`, `consent_documents`, `documents` | **CRITICAL AUTHORIZATION ORACLE PROTECTION**: Only backend Express API (`service_role`) evaluates access permissions. Ordinary users cannot probe authorization states or determine existence of other users' consents or documents. Safe UUID regex prevents fatal type cast errors. |
| `record_access_event(UUID, TEXT, UUID, UUID, TEXT, TEXT, TEXT, TEXT, TEXT)` | `VOLATILE` (`SECURITY DEFINER`) | `pg_catalog, public, pg_temp` | `authenticated`, `service_role` | `PUBLIC`, `anon` | **YES (Strictly Controlled)** | `access_logs`, `consents`, `applications` | **AUDIT AUTHENTICITY ENFORCEMENT**: Authenticated users can invoke this to record legitimate self lifecycle events (`consent_requested`, `consent_granted`, `consent_denied`, `consent_revoked`). An engine allowlist rejects client fabrication of privileged retrieval events (`retrieval_*`) or privileged outcomes (`allowed`/`denied`), and validates owner, non-blank recipient, consent, and application consistency. |
| `sync_expired_consents()` | `VOLATILE` (`SECURITY DEFINER`) | `pg_catalog, public, pg_temp` | `service_role` | `PUBLIC`, `anon`, `authenticated` | **NO (Blocked)** | `consents` | **MAINTENANCE FUNCTION**: Reconciles expired status. Restricted strictly to `service_role` background scheduler to prevent DoS or lock contention abuse by client callers. |
| `is_consent_active(consents)` | `STABLE` (`SECURITY INVOKER`) | `pg_catalog, public` | `authenticated`, `service_role` | `PUBLIC`, `anon` | **NO** (Takes table row) | None (evaluates passed record) | **CORRECTED VOLATILITY**: Corrected from `IMMUTABLE` to `STABLE` in Migration 008 because expiration depends on `NOW()`. Safe search_path prevents search path poisoning. |
| `validate_consent_request_scope_mutability()` | `VOLATILE` (`SECURITY INVOKER`) | `pg_catalog, public, pg_temp` | Trigger execution only | `PUBLIC`, `anon`, `authenticated` | **NO (Trigger)** | `consent_requests` | **CONCURRENCY RACE DEFENSE**: Acquires `FOR SHARE` lock on parent `consent_requests` row. Blocks modifications to `consent_request_fields` or `consent_request_documents` once request reaches a terminal status (`granted`, `denied`, `cancelled`). |
| `validate_consent_scope_immutability()` | `VOLATILE` (`SECURITY INVOKER`) | `pg_catalog, public, pg_temp` | Trigger execution only | `PUBLIC`, `anon`, `authenticated` | **NO (Trigger)** | None | **HISTORICAL IMMUTABILITY**: Unconditionally blocks `UPDATE` or `DELETE` on `consent_fields` and `consent_documents`. Granted scopes are an authoritative legal record that cannot be mutated. |
| `validate_consent_lifecycle()` | `VOLATILE` (`SECURITY INVOKER`) | `pg_catalog, public, pg_temp` | Trigger execution only | `PUBLIC`, `anon`, `authenticated` | **NO (Trigger)** | `consent_requests` | **PERMANENT REVOCATION FREEZING**: Unconditionally blocks `UPDATE` on any consent with `status = 'revoked'` or `revoked_at IS NOT NULL`. Blocks un-revoking back to active and protects core grant parameters (`owner_id`, `application_id`, `recipient_id`, `purpose`, `granted_at`). |
| `validate_consent_request_lifecycle()` | `VOLATILE` (`SECURITY INVOKER`) | `pg_catalog, public` | Trigger execution only | `PUBLIC`, `anon`, `authenticated` | **NO (Trigger)** | None | **TERMINAL STATUS LOCK**: Blocks modifying `owner_id`, `application_id`, or `recipient_id` and prevents status transitions out of terminal states (`granted`, `denied`, `cancelled`). |
| `validate_consent_field_scope()` | `VOLATILE` (`SECURITY INVOKER`) | `pg_catalog, public` | Trigger execution only | `PUBLIC`, `anon`, `authenticated` | **NO (Trigger)** | `consents`, `consent_request_fields` | **SCOPE CONTAINMENT**: Enforces that granted fields were explicitly requested in originating consent request. |
| `validate_consent_document_scope()` | `VOLATILE` (`SECURITY INVOKER`) | `pg_catalog, public` | Trigger execution only | `PUBLIC`, `anon`, `authenticated` | **NO (Trigger)** | `consents`, `documents`, `consent_request_documents` | **CROSS-USER GRAFT DEFENSE**: Verifies that granted document belongs to consent owner (`d.owner_id = c.owner_id`), is `active`, and category matches the originating request. |
| `validate_document_integrity()` | `VOLATILE` (`SECURITY INVOKER`) | `pg_catalog, public` | Trigger execution only | `PUBLIC`, `anon`, `authenticated` | **NO (Trigger)** | None | **STORAGE KEY IMMUTABILITY**: Enforces that `storage_key` begins with `owner_id/` and locks `owner_id` and `storage_key` against UPDATE. |
| `prevent_access_logs_mutation()` | `VOLATILE` (`SECURITY INVOKER`) | `pg_catalog` | Trigger execution only | `PUBLIC`, `anon`, `authenticated` | **NO (Trigger)** | None | **AUDIT TRAIL IMMUTABILITY**: Unconditionally raises exception on `UPDATE` or `DELETE` of `access_logs`. |
| `update_updated_at_column()` | `VOLATILE` (`SECURITY INVOKER`) | `pg_catalog, public` | Trigger execution only | `PUBLIC`, `anon`, `authenticated` | **NO (Trigger)** | None | **TIMESTAMP MAINTENANCE**: Sets `NEW.updated_at = NOW()`. |

---

## 3. Search Path Safety Verification

Under PostgreSQL security guidelines, `SECURITY DEFINER` functions execute with the privileges of the function owner (typically `postgres` or superuser). If `search_path` is unset or relies on default caller resolution, a malicious user could create an object in a writable schema (such as `public`) with the same name as a system operator or table, leading to privilege escalation.

### Standard Enforced:
1. Every `SECURITY DEFINER` function explicitly includes:
   `SET search_path = pg_catalog, public, pg_temp;`
   - `pg_catalog`: Ensures standard system operators, functions, and types resolve securely from system catalogs first.
   - `public`: Safely resolves public application tables.
   - `pg_temp`: Restricted to the end of the search path to prevent temporary table masking attacks.
2. Sensitive application tables are explicitly schema-qualified as `public.<table_name>`.
3. Trigger functions use fixed `SET search_path = pg_catalog, public;`.
