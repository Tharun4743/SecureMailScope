-- =============================================================================
-- SecureMailScope PostgreSQL / Supabase Schema (Idempotent DDL + RLS)
-- =============================================================================

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- -----------------------------------------------------------------------------
-- Updated-At Trigger Function
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION set_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- -----------------------------------------------------------------------------
-- 1. Users (RBAC-enabled accounts)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
    id VARCHAR(36) PRIMARY KEY,
    email VARCHAR(255) NOT NULL UNIQUE,
    full_name VARCHAR(160) NOT NULL,
    password_hash TEXT NOT NULL,
    role VARCHAR(32) NOT NULL DEFAULT 'Analyst' CHECK (role IN ('Admin', 'Analyst', 'Viewer')),
    is_verified BOOLEAN NOT NULL DEFAULT FALSE,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    token_version INTEGER NOT NULL DEFAULT 0,
    otp_code_hash VARCHAR(128),
    otp_expires_at TIMESTAMPTZ,
    otp_attempts INTEGER NOT NULL DEFAULT 0,
    reset_token_hash VARCHAR(128),
    reset_token_expires_at TIMESTAMPTZ,
    last_login_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_users_email ON users (email);
CREATE INDEX IF NOT EXISTS idx_users_role ON users (role);

DROP TRIGGER IF EXISTS trg_users_updated_at ON users;
CREATE TRIGGER trg_users_updated_at
    BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- -----------------------------------------------------------------------------
-- 2. Domains
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS domains (
    id VARCHAR(36) PRIMARY KEY,
    domain_name VARCHAR(255) NOT NULL UNIQUE,
    created_by VARCHAR(36) REFERENCES users(id) ON DELETE SET NULL,
    last_scanned_at TIMESTAMPTZ,
    latest_score DOUBLE PRECISION,
    total_scans INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_domains_name ON domains (domain_name);

DROP TRIGGER IF EXISTS trg_domains_updated_at ON domains;
CREATE TRIGGER trg_domains_updated_at
    BEFORE UPDATE ON domains
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- -----------------------------------------------------------------------------
-- 3. Scan Records
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS scan_records (
    id VARCHAR(36) PRIMARY KEY,
    domain_id VARCHAR(36) NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    initiated_by VARCHAR(36) REFERENCES users(id) ON DELETE SET NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'RUNNING', 'COMPLETED', 'FAILED')),
    overall_score DOUBLE PRECISION,
    risk_level VARCHAR(32),
    dkim_selectors JSONB NOT NULL DEFAULT '[]'::jsonb,
    modules_status JSONB NOT NULL DEFAULT '{}'::jsonb,
    limitations JSONB NOT NULL DEFAULT '[]'::jsonb,
    error_message TEXT,
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_scans_domain_id ON scan_records (domain_id);
CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scan_records (created_at DESC);

-- -----------------------------------------------------------------------------
-- 4. Assessment Results (Module-level scored rows)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS assessment_results (
    id VARCHAR(36) PRIMARY KEY,
    scan_id VARCHAR(36) NOT NULL REFERENCES scan_records(id) ON DELETE CASCADE,
    module_name VARCHAR(64) NOT NULL,
    category_weight DOUBLE PRECISION NOT NULL,
    raw_score DOUBLE PRECISION,
    weighted_score DOUBLE PRECISION,
    check_status VARCHAR(24) NOT NULL CHECK (check_status IN ('PASS', 'FAIL', 'WARNING', 'UNKNOWN', 'NOT TESTED')),
    summary TEXT NOT NULL,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    assessed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_assessment_scan_id ON assessment_results (scan_id);

-- -----------------------------------------------------------------------------
-- 5. Security Findings
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS security_findings (
    id VARCHAR(36) PRIMARY KEY,
    scan_id VARCHAR(36) NOT NULL REFERENCES scan_records(id) ON DELETE CASCADE,
    assessment_result_id VARCHAR(36) REFERENCES assessment_results(id) ON DELETE SET NULL,
    module_name VARCHAR(64) NOT NULL,
    rule_id VARCHAR(96) NOT NULL,
    title VARCHAR(255) NOT NULL,
    severity VARCHAR(24) NOT NULL CHECK (severity IN ('Critical', 'High', 'Medium', 'Low', 'Informational')),
    status VARCHAR(24) NOT NULL CHECK (status IN ('PASS', 'FAIL', 'WARNING', 'UNKNOWN', 'NOT TESTED')),
    expected_config TEXT NOT NULL,
    technical_explanation TEXT NOT NULL,
    recommended_remediation TEXT NOT NULL,
    deduction DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    assessed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON security_findings (scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON security_findings (severity);

-- -----------------------------------------------------------------------------
-- 6. Evidence Records
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS evidence_records (
    id VARCHAR(36) PRIMARY KEY,
    scan_id VARCHAR(36) NOT NULL REFERENCES scan_records(id) ON DELETE CASCADE,
    finding_id VARCHAR(36) REFERENCES security_findings(id) ON DELETE CASCADE,
    evidence_type VARCHAR(64) NOT NULL,
    source VARCHAR(255) NOT NULL,
    observed_value TEXT NOT NULL,
    raw_payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    collected_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_evidence_scan_id ON evidence_records (scan_id);
CREATE INDEX IF NOT EXISTS idx_evidence_finding_id ON evidence_records (finding_id);

-- -----------------------------------------------------------------------------
-- 7. AI Recommendations
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ai_recommendations (
    id VARCHAR(36) PRIMARY KEY,
    scan_id VARCHAR(36) NOT NULL REFERENCES scan_records(id) ON DELETE CASCADE,
    finding_id VARCHAR(36) REFERENCES security_findings(id) ON DELETE SET NULL,
    model_name VARCHAR(128) NOT NULL,
    is_fallback BOOLEAN NOT NULL DEFAULT FALSE,
    executive_summary TEXT NOT NULL,
    priority_rank INTEGER NOT NULL DEFAULT 1,
    risk_priority VARCHAR(32) NOT NULL,
    vulnerability_explanation TEXT NOT NULL,
    security_impact TEXT NOT NULL,
    recommended_fix TEXT NOT NULL,
    config_guidance TEXT NOT NULL,
    historical_comparison TEXT,
    referenced_finding_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_ai_rec_scan_id ON ai_recommendations (scan_id);

-- -----------------------------------------------------------------------------
-- 8. Certificates & Cryptographic Artifacts
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS certificates (
    id VARCHAR(36) PRIMARY KEY,
    scan_id VARCHAR(36) REFERENCES scan_records(id) ON DELETE CASCADE,
    domain_id VARCHAR(36) REFERENCES domains(id) ON DELETE SET NULL,
    uploaded_by VARCHAR(36) REFERENCES users(id) ON DELETE SET NULL,
    source_type VARCHAR(32) NOT NULL CHECK (source_type IN ('smtp_tls', 'uploaded_x509', 'smime', 'openpgp', 'eml_header')),
    subject TEXT NOT NULL,
    issuer TEXT NOT NULL,
    serial_number VARCHAR(128),
    san_list JSONB NOT NULL DEFAULT '[]'::jsonb,
    key_algorithm VARCHAR(64) NOT NULL,
    key_size INTEGER,
    ecc_curve VARCHAR(64),
    signature_algorithm VARCHAR(128),
    hash_algorithm VARCHAR(64),
    not_before TIMESTAMPTZ,
    not_after TIMESTAMPTZ,
    is_expired BOOLEAN NOT NULL DEFAULT FALSE,
    is_self_signed BOOLEAN NOT NULL DEFAULT FALSE,
    chain_valid BOOLEAN,
    hostname_match BOOLEAN,
    weak_crypto_flags JSONB NOT NULL DEFAULT '[]'::jsonb,
    fingerprint_sha256 VARCHAR(128),
    raw_metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_certs_scan_id ON certificates (scan_id);
CREATE INDEX IF NOT EXISTS idx_certs_fingerprint ON certificates (fingerprint_sha256);

-- -----------------------------------------------------------------------------
-- 9. Report Records
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS report_records (
    id VARCHAR(36) PRIMARY KEY,
    scan_id VARCHAR(36) NOT NULL REFERENCES scan_records(id) ON DELETE CASCADE,
    generated_by VARCHAR(36) REFERENCES users(id) ON DELETE SET NULL,
    report_format VARCHAR(16) NOT NULL CHECK (report_format IN ('pdf', 'json', 'csv')),
    file_name VARCHAR(255) NOT NULL,
    checksum_sha256 VARCHAR(128) NOT NULL,
    file_size_bytes INTEGER NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_reports_scan_id ON report_records (scan_id);

-- -----------------------------------------------------------------------------
-- Row-Level Security (RLS) Policies for Supabase / PostgreSQL RBAC
-- -----------------------------------------------------------------------------
ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE domains ENABLE ROW LEVEL SECURITY;
ALTER TABLE scan_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE assessment_results ENABLE ROW LEVEL SECURITY;
ALTER TABLE security_findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE evidence_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE ai_recommendations ENABLE ROW LEVEL SECURITY;
ALTER TABLE certificates ENABLE ROW LEVEL SECURITY;
ALTER TABLE report_records ENABLE ROW LEVEL SECURITY;

-- Service role bypasses RLS or backend sets app.current_user_id / app.current_user_role:
DROP POLICY IF EXISTS users_self_or_admin ON users;
CREATE POLICY users_self_or_admin ON users
    FOR SELECT USING (
        id = current_setting('app.current_user_id', TRUE)
        OR current_setting('app.current_user_role', TRUE) = 'Admin'
    );

DROP POLICY IF EXISTS users_admin_update ON users;
CREATE POLICY users_admin_update ON users
    FOR UPDATE USING (
        id = current_setting('app.current_user_id', TRUE)
        OR current_setting('app.current_user_role', TRUE) = 'Admin'
    );

DROP POLICY IF EXISTS domains_scoped_read ON domains;
CREATE POLICY domains_scoped_read ON domains
    FOR SELECT USING (
        created_by = current_setting('app.current_user_id', TRUE)
        OR current_setting('app.current_user_role', TRUE) = 'Admin'
        OR EXISTS (
            SELECT 1 FROM scan_records s
            WHERE s.domain_id = domains.id AND s.initiated_by = current_setting('app.current_user_id', TRUE)
        )
    );

DROP POLICY IF EXISTS domains_write_analyst_admin ON domains;
CREATE POLICY domains_write_analyst_admin ON domains
    FOR ALL USING (current_setting('app.current_user_role', TRUE) IN ('Admin', 'Analyst'))
    WITH CHECK (current_setting('app.current_user_role', TRUE) IN ('Admin', 'Analyst'));

DROP POLICY IF EXISTS scans_read_all_authenticated ON scan_records;
CREATE POLICY scans_read_all_authenticated ON scan_records
    FOR SELECT USING (
        initiated_by = current_setting('app.current_user_id', TRUE)
        OR current_setting('app.current_user_role', TRUE) = 'Admin'
    );

DROP POLICY IF EXISTS scans_write_analyst_admin ON scan_records;
CREATE POLICY scans_write_analyst_admin ON scan_records
    FOR ALL USING (
        initiated_by = current_setting('app.current_user_id', TRUE)
        OR current_setting('app.current_user_role', TRUE) = 'Admin'
    )
    WITH CHECK (
        current_setting('app.current_user_role', TRUE) IN ('Admin', 'Analyst')
    );

DROP POLICY IF EXISTS assessments_tenant_access ON assessment_results;
CREATE POLICY assessments_tenant_access ON assessment_results
    FOR ALL USING (
        EXISTS (
            SELECT 1 FROM scan_records s
            WHERE s.id = assessment_results.scan_id
              AND (s.initiated_by = current_setting('app.current_user_id', TRUE) OR current_setting('app.current_user_role', TRUE) = 'Admin')
        )
    );

DROP POLICY IF EXISTS findings_tenant_access ON security_findings;
CREATE POLICY findings_tenant_access ON security_findings
    FOR ALL USING (
        EXISTS (
            SELECT 1 FROM scan_records s
            WHERE s.id = security_findings.scan_id
              AND (s.initiated_by = current_setting('app.current_user_id', TRUE) OR current_setting('app.current_user_role', TRUE) = 'Admin')
        )
    );

DROP POLICY IF EXISTS evidences_tenant_access ON evidence_records;
CREATE POLICY evidences_tenant_access ON evidence_records
    FOR ALL USING (
        EXISTS (
            SELECT 1 FROM scan_records s
            WHERE s.id = evidence_records.scan_id
              AND (s.initiated_by = current_setting('app.current_user_id', TRUE) OR current_setting('app.current_user_role', TRUE) = 'Admin')
        )
    );

DROP POLICY IF EXISTS ai_recs_tenant_access ON ai_recommendations;
CREATE POLICY ai_recs_tenant_access ON ai_recommendations
    FOR ALL USING (
        EXISTS (
            SELECT 1 FROM scan_records s
            WHERE s.id = ai_recommendations.scan_id
              AND (s.initiated_by = current_setting('app.current_user_id', TRUE) OR current_setting('app.current_user_role', TRUE) = 'Admin')
        )
    );

DROP POLICY IF EXISTS certs_tenant_access ON certificates;
CREATE POLICY certs_tenant_access ON certificates
    FOR ALL USING (
        uploaded_by = current_setting('app.current_user_id', TRUE)
        OR current_setting('app.current_user_role', TRUE) = 'Admin'
        OR EXISTS (
            SELECT 1 FROM scan_records s
            WHERE s.id = certificates.scan_id
              AND s.initiated_by = current_setting('app.current_user_id', TRUE)
        )
    );

DROP POLICY IF EXISTS reports_tenant_access ON report_records;
CREATE POLICY reports_tenant_access ON report_records
    FOR ALL USING (
        generated_by = current_setting('app.current_user_id', TRUE)
        OR current_setting('app.current_user_role', TRUE) = 'Admin'
        OR EXISTS (
            SELECT 1 FROM scan_records s
            WHERE s.id = report_records.scan_id
              AND s.initiated_by = current_setting('app.current_user_id', TRUE)
        )
    );
