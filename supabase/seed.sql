-- Seed Data for FS-PS04 Demo Applications & Application Requirements
-- Fully idempotent insertion using ON CONFLICT clauses.

-- ============================================================================
-- 1. Demo Application: State Higher Education Merit Scholarship 2026
-- ============================================================================
INSERT INTO applications (id, slug, name, description, recipient_label, purpose, enabled)
VALUES (
    'a1111111-1111-1111-1111-111111111111',
    'state-merit-scholarship',
    'State Higher Education Merit Scholarship 2026',
    'Financial grant for meritorious students pursuing technical and professional undergraduate degrees.',
    'Department of Higher Education',
    'Eligibility evaluation, merit ranking verification, and financial assistance disbursement.',
    TRUE
) ON CONFLICT (slug) DO UPDATE SET
    name = EXCLUDED.name,
    description = EXCLUDED.description,
    recipient_label = EXCLUDED.recipient_label,
    purpose = EXCLUDED.purpose,
    enabled = EXCLUDED.enabled;

-- Requirements for Scholarship
INSERT INTO application_requirements (application_id, requirement_type, requirement_key, required)
VALUES
    ('a1111111-1111-1111-1111-111111111111', 'profile_field', 'full_name', TRUE),
    ('a1111111-1111-1111-1111-111111111111', 'profile_field', 'email', TRUE),
    ('a1111111-1111-1111-1111-111111111111', 'profile_field', 'phone', TRUE),
    ('a1111111-1111-1111-1111-111111111111', 'profile_field', 'institution', TRUE),
    ('a1111111-1111-1111-1111-111111111111', 'profile_field', 'degree', TRUE),
    ('a1111111-1111-1111-1111-111111111111', 'profile_field', 'branch', TRUE),
    ('a1111111-1111-1111-1111-111111111111', 'profile_field', 'semester', TRUE),
    ('a1111111-1111-1111-1111-111111111111', 'document_category', 'transcript', TRUE),
    ('a1111111-1111-1111-1111-111111111111', 'document_category', 'income_certificate', TRUE),
    ('a1111111-1111-1111-1111-111111111111', 'document_category', 'student_id', FALSE)
ON CONFLICT (application_id, requirement_type, requirement_key) DO UPDATE SET
    required = EXCLUDED.required;

-- ============================================================================
-- 2. Demo Application: FinTech Software Engineering Internship 2026
-- ============================================================================
INSERT INTO applications (id, slug, name, description, recipient_label, purpose, enabled)
VALUES (
    'b2222222-2222-2222-2222-222222222222',
    'fintech-swe-internship',
    'Apex FinTech Software Engineering Internship 2026',
    'Summer engineering internship program focusing on high-frequency trading and secure distributed ledgers.',
    'Apex Financial Technologies Global',
    'Candidate screening, interview scheduling, and academic background verification.',
    TRUE
) ON CONFLICT (slug) DO UPDATE SET
    name = EXCLUDED.name,
    description = EXCLUDED.description,
    recipient_label = EXCLUDED.recipient_label,
    purpose = EXCLUDED.purpose,
    enabled = EXCLUDED.enabled;

-- Requirements for Internship
INSERT INTO application_requirements (application_id, requirement_type, requirement_key, required)
VALUES
    ('b2222222-2222-2222-2222-222222222222', 'profile_field', 'full_name', TRUE),
    ('b2222222-2222-2222-2222-222222222222', 'profile_field', 'email', TRUE),
    ('b2222222-2222-2222-2222-222222222222', 'profile_field', 'phone', TRUE),
    ('b2222222-2222-2222-2222-222222222222', 'profile_field', 'institution', TRUE),
    ('b2222222-2222-2222-2222-222222222222', 'profile_field', 'degree', TRUE),
    ('b2222222-2222-2222-2222-222222222222', 'profile_field', 'branch', TRUE),
    ('b2222222-2222-2222-2222-222222222222', 'document_category', 'resume', TRUE),
    ('b2222222-2222-2222-2222-222222222222', 'document_category', 'transcript', TRUE)
ON CONFLICT (application_id, requirement_type, requirement_key) DO UPDATE SET
    required = EXCLUDED.required;

-- ============================================================================
-- 3. Demo Application: National Healthcare Research Fellowship 2026
-- ============================================================================
INSERT INTO applications (id, slug, name, description, recipient_label, purpose, enabled)
VALUES (
    'c3333333-3333-3333-3333-333333333333',
    'health-research-fellowship',
    'National Healthcare Research Fellowship 2026',
    'Government fellowship supporting interdisciplinary clinical informatics and data science research.',
    'National Health Research Council',
    'Research candidate credentials verification, residential eligibility, and stipend disbursement.',
    TRUE
) ON CONFLICT (slug) DO UPDATE SET
    name = EXCLUDED.name,
    description = EXCLUDED.description,
    recipient_label = EXCLUDED.recipient_label,
    purpose = EXCLUDED.purpose,
    enabled = EXCLUDED.enabled;

-- Requirements for Health Research Fellowship
INSERT INTO application_requirements (application_id, requirement_type, requirement_key, required)
VALUES
    ('c3333333-3333-3333-3333-333333333333', 'profile_field', 'full_name', TRUE),
    ('c3333333-3333-3333-3333-333333333333', 'profile_field', 'email', TRUE),
    ('c3333333-3333-3333-3333-333333333333', 'profile_field', 'phone', TRUE),
    ('c3333333-3333-3333-3333-333333333333', 'profile_field', 'institution', TRUE),
    ('c3333333-3333-3333-3333-333333333333', 'profile_field', 'degree', TRUE),
    ('c3333333-3333-3333-3333-333333333333', 'profile_field', 'branch', TRUE),
    ('c3333333-3333-3333-3333-333333333333', 'profile_field', 'address_line', TRUE),
    ('c3333333-3333-3333-3333-333333333333', 'profile_field', 'city', TRUE),
    ('c3333333-3333-3333-3333-333333333333', 'profile_field', 'state', TRUE),
    ('c3333333-3333-3333-3333-333333333333', 'profile_field', 'postal_code', TRUE),
    ('c3333333-3333-3333-3333-333333333333', 'document_category', 'resume', TRUE),
    ('c3333333-3333-3333-3333-333333333333', 'document_category', 'transcript', TRUE),
    ('c3333333-3333-3333-3333-333333333333', 'document_category', 'address_proof', TRUE)
ON CONFLICT (application_id, requirement_type, requirement_key) DO UPDATE SET
    required = EXCLUDED.required;
