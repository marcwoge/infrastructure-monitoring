-- SPDX-License-Identifier: AGPL-3.0-only

-- Availability reports (SLA): target and monthly e-mail per tenant. A missing row means the defaults
-- (target 99.9 %, no e-mail).
CREATE TABLE tenant_reports (
    tenant_id     BIGINT PRIMARY KEY REFERENCES tenants (id) ON DELETE CASCADE,
    sla_target    DOUBLE PRECISION NOT NULL DEFAULT 99.9 CHECK (sla_target > 0 AND sla_target <= 100),
    enabled       BOOLEAN NOT NULL DEFAULT false,
    -- e-mail channel whose SMTP settings are used (its recipients unless recipients is set)
    channel_id    BIGINT REFERENCES notification_channels (id) ON DELETE SET NULL,
    recipients    TEXT[] NOT NULL DEFAULT '{}',
    locale        TEXT NOT NULL DEFAULT 'de',
    -- when the e-mail was last switched on: the first report covers the first full month after it
    enabled_since TIMESTAMPTZ,
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- One row per tenant and reported month, claimed before sending so a report goes out at most once
-- (also after a restart or with several cores). Failed attempts are retried a few times.
CREATE TABLE report_deliveries (
    tenant_id  BIGINT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    period     DATE NOT NULL, -- first day of the reported month
    status     TEXT NOT NULL CHECK (status IN ('sending', 'sent', 'failed')),
    attempts   INTEGER NOT NULL DEFAULT 1,
    error      TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, period)
);

CREATE INDEX alerts_report_idx ON alerts (tenant, rule_kind, started_at);
