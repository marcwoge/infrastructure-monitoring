-- SPDX-License-Identifier: AGPL-3.0-only

-- Installed extension packages (the manifest is kept as uploaded).
CREATE TABLE extensions (
    id           TEXT PRIMARY KEY,
    version      TEXT NOT NULL,
    manifest     TEXT NOT NULL,
    source       TEXT NOT NULL DEFAULT 'upload',
    enabled      BOOLEAN NOT NULL DEFAULT true,
    installed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Monitored devices/services created from an extension.
CREATE TABLE extension_instances (
    id           BIGSERIAL PRIMARY KEY,
    extension_id TEXT NOT NULL REFERENCES extensions (id) ON DELETE CASCADE,
    tenant_id    BIGINT NOT NULL REFERENCES tenants (id) ON DELETE RESTRICT,
    name         TEXT NOT NULL,
    site         TEXT NOT NULL DEFAULT '',
    settings     JSONB NOT NULL DEFAULT '{}',
    secret       BYTEA,
    enabled      BOOLEAN NOT NULL DEFAULT true,
    last_run_at  TIMESTAMPTZ,
    last_up      BOOLEAN,
    last_error   TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name)
);
