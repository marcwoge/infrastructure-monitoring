-- SPDX-License-Identifier: AGPL-3.0-only

-- Services that are expected to be down on a system (shown, but not a problem and not alerted).
CREATE TABLE service_ignores (
    tenant     TEXT NOT NULL,
    host       TEXT NOT NULL,          -- lower case
    service    TEXT NOT NULL,          -- systemd unit or Windows service name
    created_by TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant, host, service)
);

-- A systemd unit failed, or a Windows service set to start automatically is not running (for 5 minutes).
INSERT INTO alert_rules (kind, severity, threshold, for_seconds) VALUES
    ('service_down', 'warning', 0, 300);
