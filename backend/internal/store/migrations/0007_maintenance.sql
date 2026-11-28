-- SPDX-License-Identifier: AGPL-3.0-only

-- Planned maintenance: alerts in scope are recorded but not notified.
-- Scope: tenant '' = everything (incl. the platform); otherwise one tenant,
-- optionally narrowed to one site or one system.
CREATE TABLE maintenance_windows (
    id         BIGSERIAL PRIMARY KEY,
    tenant     TEXT NOT NULL DEFAULT '',
    site       TEXT NOT NULL DEFAULT '',
    host       TEXT NOT NULL DEFAULT '',
    starts_at  TIMESTAMPTZ NOT NULL,
    ends_at    TIMESTAMPTZ NOT NULL,
    reason     TEXT NOT NULL,
    created_by BIGINT REFERENCES users (id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (ends_at > starts_at),
    CHECK (tenant <> '' OR (site = '' AND host = '')),
    CHECK (site = '' OR host = '')
);
CREATE INDEX maintenance_windows_ends_idx ON maintenance_windows (ends_at);
