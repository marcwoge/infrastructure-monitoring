-- SPDX-License-Identifier: AGPL-3.0-only

-- Network discovery: the runner of a site collector sweeps the configured ranges of its network on a schedule
-- (ICMP, TCP connect on a few ports, ARP table, SNMP system group, reverse DNS) and reports the hosts it found.
-- A site is a site collector of a tenant (tenant + collector name, as in agents). Deleting the tenant deletes its
-- sites with their credentials and devices.

CREATE TABLE discovery_sites (
    id             BIGSERIAL PRIMARY KEY,
    tenant_id      BIGINT      NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    collector      TEXT        NOT NULL,
    enabled        BOOLEAN     NOT NULL DEFAULT true,
    -- IPv4 ranges (private, at most /22 each) and addresses or ranges left out
    subnets        TEXT[]      NOT NULL DEFAULT '{}',
    exclude        TEXT[]      NOT NULL DEFAULT '{}',
    ports          INT[]       NOT NULL DEFAULT '{}',
    rate           INT         NOT NULL DEFAULT 100 CHECK (rate BETWEEN 1 AND 2000), -- probes per second
    interval_hours INT         NOT NULL DEFAULT 24 CHECK (interval_hours BETWEEN 1 AND 720),
    -- SNMP read credentials tried on each host, sealed by the vault ([]discovery.SNMPCredential)
    secret         BYTEA,
    -- alert rule "unknown device": off until an administrator has reviewed the first results
    alert_unknown  BOOLEAN     NOT NULL DEFAULT false,
    -- the collector took the current run (claim); run_requested: "Run now"
    run_started_at TIMESTAMPTZ,
    run_requested  BOOLEAN     NOT NULL DEFAULT false,
    -- the last report: when it arrived, how many addresses and devices, error ('' = none: the run was complete)
    last_run_at    TIMESTAMPTZ,
    -- the last complete report (not cut short by the timeout)
    last_complete_at TIMESTAMPTZ,
    last_scanned   INT         NOT NULL DEFAULT 0,
    last_found     INT         NOT NULL DEFAULT 0,
    last_error     TEXT        NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, collector)
);

-- Devices found. A device is the same while its MAC address stays (DHCP may change its address); without a MAC
-- (routed networks) or with a locally administered one (randomised, e.g. private Wi-Fi addresses of phones) the
-- address identifies it.
CREATE TABLE discovered_devices (
    id          BIGSERIAL PRIMARY KEY,
    site        BIGINT      NOT NULL REFERENCES discovery_sites (id) ON DELETE CASCADE,
    ident       TEXT        NOT NULL, -- MAC address, or "ip:" and the address
    ip          TEXT        NOT NULL,
    mac         TEXT        NOT NULL DEFAULT '',
    random_mac  BOOLEAN     NOT NULL DEFAULT false,
    vendor      TEXT        NOT NULL DEFAULT '',
    hostname    TEXT        NOT NULL DEFAULT '',
    ports       INT[]       NOT NULL DEFAULT '{}',
    snmp_name   TEXT        NOT NULL DEFAULT '',
    snmp_descr  TEXT        NOT NULL DEFAULT '',
    snmp_oid    TEXT        NOT NULL DEFAULT '',
    first_seen  TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen   TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- new (not reviewed), ignored or known; set by an administrator
    status      TEXT        NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'ignored', 'known')),
    status_by   TEXT        NOT NULL DEFAULT '',
    status_at   TIMESTAMPTZ,
    UNIQUE (site, ident)
);
CREATE INDEX discovered_devices_site_seen ON discovered_devices (site, last_seen);

-- A device seen recently by a site with the alert switched on is neither monitored nor marked as ignored or known.
INSERT INTO alert_rules (kind, severity, threshold, for_seconds) VALUES
    ('unknown_device', 'warning', 0, 0);
