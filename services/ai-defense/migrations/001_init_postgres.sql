-- ============================================================================
-- AI DEFENSE GATEWAY (:4001) — PRODUCTION POSTGRESQL 16+ MIGRATION (001)
-- Tuân thủ: OWASP Top 10 for LLM, Nghị định 13/2023/NĐ-CP & Least Privilege DB
-- ============================================================================

BEGIN;

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1. Chuỗi Nhật ký Kiểm toán Bất biến (Tamper-Evident SHA-256 Hash Chain)
CREATE TABLE IF NOT EXISTS audit_chain (
    seq_index        BIGINT PRIMARY KEY,
    occurred_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    event_kind       VARCHAR(64) NOT NULL,
    summary_json     JSONB NOT NULL DEFAULT '{}'::jsonb,
    prev_hash        CHAR(64) NOT NULL,
    entry_hash       CHAR(64) NOT NULL UNIQUE,
    CONSTRAINT chk_audit_hash_hex CHECK (entry_hash ~ '^[0-9a-f]{64}$' AND prev_hash ~ '^[0-9a-f]{64}$')
);

CREATE INDEX IF NOT EXISTS idx_audit_chain_occurred_at ON audit_chain (occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_chain_event_kind  ON audit_chain (event_kind);
CREATE INDEX IF NOT EXISTS idx_audit_chain_summary_gin ON audit_chain USING GIN (summary_json);

-- Trigger bảo vệ tính bất biến (Append-Only): cấm sửa/xóa bản ghi kiểm toán
CREATE OR REPLACE FUNCTION prevent_audit_chain_mutation()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_chain is append-only and immutable (attempted %)', TG_OP;
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_chain_immutable ON audit_chain;
CREATE TRIGGER trg_audit_chain_immutable
    BEFORE UPDATE OR DELETE ON audit_chain
    FOR EACH ROW EXECUTE FUNCTION prevent_audit_chain_mutation();

-- 2. Bảng Quản trị Đa Khách Hàng (Multi-Tenant RBAC) & Salted scrypt API Keys
CREATE TABLE IF NOT EXISTS tenants (
    tenant_id                VARCHAR(64) PRIMARY KEY,
    display_name             VARCHAR(160) NOT NULL,
    tier                     VARCHAR(32) NOT NULL CHECK (tier IN ('ENTERPRISE_BANK', 'GOVERNMENT_CRITICAL', 'STANDARD_ENTERPRISE')),
    rpm_limit                INTEGER NOT NULL CHECK (rpm_limit > 0),
    token_budget_usd         NUMERIC(12, 4) NOT NULL CHECK (token_budget_usd >= 0),
    total_requests           BIGINT NOT NULL DEFAULT 0,
    total_tokens_consumed    BIGINT NOT NULL DEFAULT 0,
    estimated_spend_usd      NUMERIC(12, 6) NOT NULL DEFAULT 0,
    created_at               TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at               TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS tenant_api_keys (
    key_id                   VARCHAR(48) PRIMARY KEY,
    tenant_id                VARCHAR(64) NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    key_prefix               VARCHAR(32) NOT NULL,
    role                     VARCHAR(32) NOT NULL,
    label                    VARCHAR(80) NOT NULL,
    scopes                   TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    salt_hex                 CHAR(32) NOT NULL,
    scrypt_hash_hex          CHAR(64) NOT NULL,
    hash_algorithm           VARCHAR(32) NOT NULL DEFAULT 'scrypt-N16384-r8-p1',
    revoked                  BOOLEAN NOT NULL DEFAULT FALSE,
    expires_at               TIMESTAMPTZ,
    last_used_at             TIMESTAMPTZ,
    created_at               TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_tenant_keys_tenant_active ON tenant_api_keys (tenant_id, revoked);
CREATE INDEX IF NOT EXISTS idx_tenant_keys_prefix        ON tenant_api_keys (key_prefix);

-- 3. Chính sách Tường lửa Động theo Tenant (Dynamic Tenant Policy Engine)
CREATE TABLE IF NOT EXISTS tenant_policies (
    tenant_id                        VARCHAR(64) PRIMARY KEY REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    mode                             VARCHAR(24) NOT NULL DEFAULT 'ENTERPRISE_STRICT'
                                     CHECK (mode IN ('ENTERPRISE_STRICT', 'BALANCED', 'MONITOR_ONLY')),
    block_prompt_injection           BOOLEAN NOT NULL DEFAULT TRUE,
    redact_pii                       BOOLEAN NOT NULL DEFAULT TRUE,
    crescendo_block_threshold        SMALLINT NOT NULL DEFAULT 70 CHECK (crescendo_block_threshold BETWEEN 30 AND 100),
    custom_blocked_keywords          TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    require_human_approval_over_vnd  BIGINT NOT NULL DEFAULT 10000000 CHECK (require_human_approval_over_vnd >= 0),
    version                          INTEGER NOT NULL DEFAULT 1,
    updated_at                       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 4. Bảng Ghim SHA-256 Schema Công cụ MCP (Chống OWASP Agentic AI Rug-Pull)
CREATE TABLE IF NOT EXISTS mcp_schema_pins (
    server_id          VARCHAR(128) NOT NULL,
    tool_name          VARCHAR(120) NOT NULL,
    schema_sha256      CHAR(64) NOT NULL,
    pinned_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_verified_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (server_id, tool_name),
    CONSTRAINT chk_mcp_pin_hex CHECK (schema_sha256 ~ '^[0-9a-f]{64}$')
);

CREATE INDEX IF NOT EXISTS idx_mcp_pins_server ON mcp_schema_pins (server_id);

-- 5. Bảng Sự cố Bảo mật SOC & MITRE ATLAS Attacker Profiles + SOAR Dead-Letter Queue
CREATE TABLE IF NOT EXISTS security_incidents (
    incident_id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    occurred_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    tenant_id           VARCHAR(64) REFERENCES tenants(tenant_id),
    source_module       VARCHAR(48) NOT NULL,
    verdict             VARCHAR(32) NOT NULL,
    risk_level          VARCHAR(16) NOT NULL CHECK (risk_level IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    risk_score          SMALLINT NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    attack_type         VARCHAR(64) NOT NULL,
    mitre_atlas_ids     TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    pii_redacted_count  INTEGER NOT NULL DEFAULT 0,
    trace_id            CHAR(32),
    audit_hash          CHAR(64),
    summary_redacted    TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_incidents_occurred_at ON security_incidents (occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_risk_level  ON security_incidents (risk_level, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_tenant      ON security_incidents (tenant_id, occurred_at DESC);

CREATE TABLE IF NOT EXISTS soar_dead_letter_queue (
    dlq_id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    event_id            VARCHAR(64) NOT NULL,
    channel             VARCHAR(32) NOT NULL,
    target_endpoint     VARCHAR(255) NOT NULL,
    payload_json        JSONB NOT NULL,
    attempts            SMALLINT NOT NULL DEFAULT 3,
    last_error          TEXT NOT NULL,
    failed_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    replayed_at         TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_soar_dlq_pending ON soar_dead_letter_queue (failed_at DESC) WHERE replayed_at IS NULL;

-- 6. Seed 3 Tenant Doanh nghiệp Chuẩn
INSERT INTO tenants (tenant_id, display_name, tier, rpm_limit, token_budget_usd)
VALUES
    ('FintechBank-VN',    'Ngân hàng Số FintechBank Việt Nam',           'ENTERPRISE_BANK',     120, 250.0000),
    ('GovPortal-VN',      'Cổng Dịch vụ Công Quốc gia (GovPortal-VN)',   'GOVERNMENT_CRITICAL',  90, 150.0000),
    ('EnterpriseAI-Demo', 'Doanh nghiệp AI Demo (Hackathon Sandbox)',    'STANDARD_ENTERPRISE',  60,  50.0000)
ON CONFLICT (tenant_id) DO NOTHING;

-- 7. LEAST-PRIVILEGE RUNTIME DATABASE USER (aid_app_user)
-- Tuyệt đối KHÔNG cấp SUPERUSER, CREATEDB, CREATEROLE, DROP, TRUNCATE hay ALTER!
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aid_app_user') THEN
        CREATE ROLE aid_app_user LOGIN PASSWORD 'CHANGE_ME_BEFORE_PRODUCTION_DEPLOY'
            NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION;
    END IF;
END
$$;

REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO aid_app_user;
GRANT SELECT, INSERT, UPDATE, DELETE ON
    tenants,
    tenant_api_keys,
    tenant_policies,
    mcp_schema_pins,
    security_incidents,
    soar_dead_letter_queue
TO aid_app_user;
-- audit_chain chỉ cấp SELECT + INSERT (tuyệt đối không cấp UPDATE/DELETE)
GRANT SELECT, INSERT ON audit_chain TO aid_app_user;

COMMIT;
