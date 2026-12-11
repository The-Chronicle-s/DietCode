-- Ghost Paper Module 3: Encrypted Data Tables, Least-Privilege DB Roles & Row-Level Security
-- Deployment template for PostgreSQL 16+ on internal `data_net`.

-- 1. Least-privilege database roles (no superuser, no bulk COPY/pg_read_server_files)
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gp_setter_role') THEN
        CREATE ROLE gp_setter_role NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gp_trustee_role') THEN
        CREATE ROLE gp_trustee_role NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gp_centre_role') THEN
        CREATE ROLE gp_centre_role NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gp_admin_role') THEN
        CREATE ROLE gp_admin_role NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gp_auditor_role') THEN
        CREATE ROLE gp_auditor_role NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gp_backup_role') THEN
        CREATE ROLE gp_backup_role NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
    END IF;
END $$;

-- 2. Encrypted Question Bank (3,000 questions, 10 topics, 40 setters)
CREATE TABLE IF NOT EXISTS gp_questions (
    question_id     TEXT PRIMARY KEY,
    topic           TEXT NOT NULL,
    setter_id       TEXT NOT NULL,
    kek_version     TEXT NOT NULL,
    wrapped_dek     TEXT NOT NULL,
    iv_b64          TEXT NOT NULL,
    ciphertext_b64  TEXT NOT NULL,
    auth_tag_b64    TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. Encrypted Paper Packages (500 centres, Paper A / Paper B, bound to paper_id + centre_id + version)
CREATE TABLE IF NOT EXISTS gp_paper_packages (
    paper_id        TEXT NOT NULL,
    centre_id       TEXT NOT NULL,
    version         TEXT NOT NULL,
    fingerprint     TEXT NOT NULL,
    package_sha256  TEXT NOT NULL,
    kek_version     TEXT NOT NULL,
    wrapped_dek     TEXT NOT NULL,
    iv_b64          TEXT NOT NULL,
    ciphertext_b64  TEXT NOT NULL,
    auth_tag_b64    TEXT NOT NULL,
    question_ids    JSONB NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (paper_id, centre_id, version)
);

-- 4. Backup & Restore Audit Log
CREATE TABLE IF NOT EXISTS gp_backup_audit (
    id              BIGSERIAL PRIMARY KEY,
    occurred_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    operation       TEXT NOT NULL CHECK (operation IN ('BACKUP', 'RESTORE', 'VERIFY')),
    actor_id        TEXT NOT NULL,
    backup_sha256   TEXT NOT NULL,
    outcome         TEXT NOT NULL
);

-- 5. Enable Row-Level Security (RLS)
ALTER TABLE gp_questions ENABLE ROW LEVEL SECURITY;
ALTER TABLE gp_questions FORCE ROW LEVEL SECURITY;

ALTER TABLE gp_paper_packages ENABLE ROW LEVEL SECURITY;
ALTER TABLE gp_paper_packages FORCE ROW LEVEL SECURITY;

-- Setters can only SELECT/INSERT/UPDATE their own questions
CREATE POLICY setter_isolation_policy ON gp_questions
    FOR ALL
    TO gp_setter_role
    USING (setter_id = current_setting('app.current_user_id', true))
    WITH CHECK (setter_id = current_setting('app.current_user_id', true));

-- Centres can only SELECT their own assigned paper packages
CREATE POLICY centre_isolation_policy ON gp_paper_packages
    FOR SELECT
    TO gp_centre_role
    USING (centre_id = current_setting('app.current_centre_id', true));

-- 6. Least-privilege table grants
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;

GRANT SELECT, INSERT, UPDATE ON gp_questions TO gp_setter_role;
GRANT SELECT ON gp_paper_packages TO gp_centre_role;
GRANT SELECT ON gp_backup_audit TO gp_auditor_role;
GRANT SELECT, INSERT ON gp_backup_audit TO gp_backup_role;
