-- Ghost Paper Module 2: Authentication, RBAC, Quorum & Centre-Binding Schema
-- Deployed on internal PostgreSQL (data_net only; never publicly accessible).

CREATE TABLE IF NOT EXISTS gp_users (
    user_id         TEXT PRIMARY KEY,
    username        TEXT NOT NULL UNIQUE,
    password_hash   TEXT NOT NULL,
    role            TEXT NOT NULL CHECK (role IN ('setter', 'trustee', 'admin', 'centre', 'auditor')),
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    mfa_required    BOOLEAN NOT NULL DEFAULT FALSE,
    mfa_secret_enc  TEXT,
    centre_id       TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS gp_sessions (
    session_id          TEXT PRIMARY KEY,
    user_id             TEXT NOT NULL REFERENCES gp_users(user_id) ON DELETE CASCADE,
    role                TEXT NOT NULL,
    mfa_verified        BOOLEAN NOT NULL DEFAULT FALSE,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at          TIMESTAMPTZ NOT NULL,
    refresh_expires_at  TIMESTAMPTZ NOT NULL,
    revoked             BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE TABLE IF NOT EXISTS gp_revoked_tokens (
    jti         TEXT PRIMARY KEY,
    expires_at  TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS gp_centre_bindings (
    centre_id           TEXT PRIMARY KEY,
    assigned_paper_id   TEXT NOT NULL,
    expires_at          TIMESTAMPTZ NOT NULL,
    last_nonce_counter  BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS gp_paper_release_policies (
    paper_id            TEXT PRIMARY KEY,
    release_time_utc    TIMESTAMPTZ NOT NULL,
    required_approvals  INTEGER NOT NULL DEFAULT 3 CHECK (required_approvals >= 3),
    total_trustees      INTEGER NOT NULL DEFAULT 5 CHECK (total_trustees = 5)
);

CREATE TABLE IF NOT EXISTS gp_trustee_approvals (
    paper_id        TEXT NOT NULL REFERENCES gp_paper_release_policies(paper_id) ON DELETE CASCADE,
    trustee_user_id TEXT NOT NULL REFERENCES gp_users(user_id),
    approved_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (paper_id, trustee_user_id)
);

CREATE TABLE IF NOT EXISTS gp_auth_audit_log (
    id          BIGSERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    event_type  TEXT NOT NULL,
    actor_id    TEXT,
    actor_role  TEXT,
    client_ip   TEXT,
    outcome     TEXT NOT NULL,
    reason      TEXT
);

CREATE INDEX IF NOT EXISTS idx_gp_sessions_user ON gp_sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_gp_audit_time ON gp_auth_audit_log(occurred_at DESC);
