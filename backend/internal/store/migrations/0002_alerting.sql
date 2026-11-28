-- SPDX-License-Identifier: AGPL-3.0-only

-- Every system that ever reported metrics. Kept until removed in the UI, so
-- "host down" keeps firing even after the metrics lookback window.
CREATE TABLE hosts (
    id         BIGSERIAL PRIMARY KEY,
    tenant     TEXT NOT NULL,
    host       TEXT NOT NULL,
    site       TEXT NOT NULL DEFAULT '',
    os         TEXT NOT NULL DEFAULT '',
    first_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen  TIMESTAMPTZ NOT NULL,
    UNIQUE (tenant, host)
);

CREATE TABLE notification_channels (
    id              BIGSERIAL PRIMARY KEY,
    name            TEXT NOT NULL,
    type            TEXT NOT NULL CHECK (type IN ('email', 'telegram', 'ntfy', 'webhook')),
    config          JSONB NOT NULL DEFAULT '{}',
    secret          BYTEA,                -- encrypted with the settings key
    enabled         BOOLEAN NOT NULL DEFAULT true,
    min_severity    TEXT NOT NULL DEFAULT 'warning' CHECK (min_severity IN ('info', 'warning', 'critical')),
    tenant_id       BIGINT REFERENCES tenants (id) ON DELETE CASCADE, -- NULL = all tenants + platform
    locale          TEXT NOT NULL DEFAULT 'de',
    send_resolved   BOOLEAN NOT NULL DEFAULT true,
    last_success_at TIMESTAMPTZ,
    last_error      TEXT,
    last_error_at   TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Built-in rules; thresholds and severities are editable in the UI.
CREATE TABLE alert_rules (
    kind        TEXT PRIMARY KEY,
    enabled     BOOLEAN NOT NULL DEFAULT true,
    severity    TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
    threshold   DOUBLE PRECISION NOT NULL,
    for_seconds INTEGER NOT NULL DEFAULT 0 CHECK (for_seconds >= 0),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO alert_rules (kind, severity, threshold, for_seconds) VALUES
    ('host_down',          'critical',  5,   0),   -- minutes without data
    ('cpu_high',           'warning',  90, 600),   -- percent
    ('memory_high',        'warning',  90, 600),
    ('disk_full',          'warning',  85, 300),
    ('disk_critical',      'critical', 95, 120),
    ('platform_component', 'critical',  0, 120);

CREATE TABLE alerts (
    id               BIGSERIAL PRIMARY KEY,
    fingerprint      TEXT NOT NULL,
    rule_kind        TEXT NOT NULL,
    severity         TEXT NOT NULL,
    status           TEXT NOT NULL CHECK (status IN ('pending', 'firing', 'resolved')),
    tenant           TEXT NOT NULL DEFAULT '',
    site             TEXT NOT NULL DEFAULT '',
    host             TEXT NOT NULL DEFAULT '',
    subject          TEXT NOT NULL DEFAULT '',  -- e.g. mount point or component
    value            DOUBLE PRECISION,
    threshold        DOUBLE PRECISION,
    started_at       TIMESTAMPTZ NOT NULL,
    firing_at        TIMESTAMPTZ,
    resolved_at      TIMESTAMPTZ,
    last_seen_at     TIMESTAMPTZ NOT NULL,
    last_notified_at TIMESTAMPTZ,
    acked_by         BIGINT REFERENCES users (id) ON DELETE SET NULL,
    acked_at         TIMESTAMPTZ
);
CREATE UNIQUE INDEX alerts_open_fingerprint ON alerts (fingerprint) WHERE status <> 'resolved';
CREATE INDEX alerts_status_idx ON alerts (status, started_at DESC);
