-- SPDX-License-Identifier: AGPL-3.0-only

-- Alloy instances that fetch their configuration from the core (remotecfg).
CREATE TABLE agents (
    id            BIGSERIAL PRIMARY KEY,
    tenant        TEXT NOT NULL,
    agent_id      TEXT NOT NULL,              -- self-reported ID (host name)
    name          TEXT NOT NULL DEFAULT '',
    kind          TEXT NOT NULL DEFAULT 'server' CHECK (kind IN ('server', 'collector')),
    os            TEXT NOT NULL DEFAULT '',
    site          TEXT NOT NULL DEFAULT '',
    version       TEXT NOT NULL DEFAULT '',
    first_seen    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_contact  TIMESTAMPTZ NOT NULL DEFAULT now(),
    config_hash   TEXT NOT NULL DEFAULT '',
    config_status TEXT NOT NULL DEFAULT '',   -- applied | applying | failed
    config_error  TEXT,
    UNIQUE (tenant, agent_id)
);

-- Monitoring modules (databases, IIS, log files, …) assigned to matching agents.
CREATE TABLE agent_profiles (
    id         BIGSERIAL PRIMARY KEY,
    name       TEXT NOT NULL,
    tenant_id  BIGINT REFERENCES tenants (id) ON DELETE CASCADE, -- NULL = all tenants
    os         TEXT NOT NULL DEFAULT '' CHECK (os IN ('', 'linux', 'windows')),
    site       TEXT NOT NULL DEFAULT '',
    hosts      TEXT[] NOT NULL DEFAULT '{}',  -- empty = all matching hosts
    modules    JSONB NOT NULL DEFAULT '[]',   -- non-secret module settings
    secret     BYTEA,                         -- encrypted module secrets (passwords, DSNs)
    enabled    BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Network devices polled via SNMP by a collector.
CREATE TABLE devices (
    id         BIGSERIAL PRIMARY KEY,
    tenant_id  BIGINT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name       TEXT NOT NULL CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$'),
    address    TEXT NOT NULL,
    collector  TEXT NOT NULL DEFAULT '',     -- agent_id of a site collector; '' = central collector
    site       TEXT NOT NULL DEFAULT '',
    modules    TEXT NOT NULL DEFAULT 'system,if_mib',
    snmp_version TEXT NOT NULL DEFAULT '2c' CHECK (snmp_version IN ('2c', '3')),
    secret     BYTEA,                        -- encrypted SNMP credentials
    enabled    BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name)
);

-- Synthetic checks: websites, TLS certificates, TCP ports, ping.
CREATE TABLE checks (
    id         BIGSERIAL PRIMARY KEY,
    tenant_id  BIGINT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name       TEXT NOT NULL CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$'),
    type       TEXT NOT NULL CHECK (type IN ('http', 'tcp', 'icmp')),
    target     TEXT NOT NULL,
    collector  TEXT NOT NULL DEFAULT '',     -- '' = central collector
    enabled    BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name)
);

INSERT INTO alert_rules (kind, severity, threshold, for_seconds) VALUES
    ('device_down',  'critical',  0, 180),
    ('check_failed', 'critical',  0, 120),
    ('cert_expiry',  'warning',  21,   0),    -- days until expiry
    ('database_down', 'critical', 0, 120);
