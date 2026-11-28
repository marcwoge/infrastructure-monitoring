-- Two-factor authentication (TOTP) for local accounts.
-- Secrets are encrypted with the vault key (AES-256-GCM) before they are stored.
ALTER TABLE users
    ADD COLUMN totp_secret     BYTEA,
    ADD COLUMN totp_pending    BYTEA,       -- secret being set up, not yet confirmed
    ADD COLUMN totp_enabled_at TIMESTAMPTZ,
    ADD COLUMN totp_last_step  BIGINT;      -- last accepted time step (no code is accepted twice)

CREATE TABLE user_recovery_codes (
    user_id   BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    code_hash BYTEA NOT NULL,
    used_at   TIMESTAMPTZ,
    PRIMARY KEY (user_id, code_hash)
);

-- A pending session only allows the second login step.
ALTER TABLE sessions ADD COLUMN pending BOOLEAN NOT NULL DEFAULT false;
