-- SPDX-License-Identifier: AGPL-3.0-only

-- Network vulnerability scans from an existing Greenbone Community Edition / OpenVAS installation. Ironwatch reads
-- the last report of each scan task over GMP (read-only; the scans are scheduled in Greenbone), either from the core
-- or from the runner of a site collector, and ties the results to the monitored systems by address and host name.

CREATE TABLE greenbone_connections (
    id               BIGSERIAL PRIMARY KEY,
    name             TEXT        NOT NULL UNIQUE,
    -- the tenant whose systems the scans cover (NULL = all tenants; only for administrators of all tenants)
    tenant_id        BIGINT      REFERENCES tenants (id) ON DELETE CASCADE,
    -- '' = the core connects; otherwise the runner of this site collector of the tenant
    collector        TEXT        NOT NULL DEFAULT '',
    -- host:port of gvmd (TLS), or the path of its unix socket (site collector only)
    address          TEXT        NOT NULL,
    verify_tls       BOOLEAN     NOT NULL DEFAULT true,
    ca_pem           TEXT        NOT NULL DEFAULT '',
    -- user name and password, sealed by the vault
    secret           BYTEA,
    task_filter      TEXT        NOT NULL DEFAULT '',
    min_qod          INT         NOT NULL DEFAULT 70 CHECK (min_qod BETWEEN 0 AND 100),
    interval_minutes INT         NOT NULL DEFAULT 60 CHECK (interval_minutes BETWEEN 15 AND 1440),
    enabled          BOOLEAN     NOT NULL DEFAULT true,
    -- the current fetch (claimed by the core or a runner) and "Import now"
    run_started_at   TIMESTAMPTZ,
    run_requested    BOOLEAN     NOT NULL DEFAULT false,
    -- the last fetch: when, error ('' = none), the reports read, results kept; last_success_at: last fetch without error
    last_run_at      TIMESTAMPTZ,
    last_success_at  TIMESTAMPTZ,
    last_error       TEXT        NOT NULL DEFAULT '',
    gmp_version      TEXT        NOT NULL DEFAULT '',
    last_reports     JSONB       NOT NULL DEFAULT '[]',
    last_results     INT         NOT NULL DEFAULT 0,
    truncated        BOOLEAN     NOT NULL DEFAULT false,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (collector = '' OR tenant_id IS NOT NULL)
);

-- The results of the last reports of a connection. A result that is no longer in the reports is removed.
CREATE TABLE greenbone_findings (
    id            BIGSERIAL PRIMARY KEY,
    connection    BIGINT      NOT NULL REFERENCES greenbone_connections (id) ON DELETE CASCADE,
    ip            TEXT        NOT NULL,
    port          TEXT        NOT NULL,
    oid           TEXT        NOT NULL,
    hostname      TEXT        NOT NULL DEFAULT '',
    name          TEXT        NOT NULL,
    -- critical, high, medium or low (from the CVSS score after Greenbone's overrides)
    severity      TEXT        NOT NULL,
    score         REAL        NOT NULL,
    qod           INT         NOT NULL,
    cves          TEXT[]      NOT NULL DEFAULT '{}',
    solution      TEXT        NOT NULL DEFAULT '',
    solution_type TEXT        NOT NULL DEFAULT '',
    task          TEXT        NOT NULL DEFAULT '',
    -- who may see it: the tenant of the matched system, else the connection's tenant ('' = administrators of all tenants)
    tenant        TEXT        NOT NULL DEFAULT '',
    -- the monitored system it belongs to ('' = none matched): host (agent), device (SNMP) or extension (instance)
    system_kind   TEXT        NOT NULL DEFAULT '',
    system_id     BIGINT      NOT NULL DEFAULT 0,
    system        TEXT        NOT NULL DEFAULT '',
    site          TEXT        NOT NULL DEFAULT '',
    -- several systems have this address or name (no unique match)
    ambiguous     BOOLEAN     NOT NULL DEFAULT false,
    first_seen    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (connection, ip, port, oid)
);
CREATE INDEX greenbone_findings_tenant ON greenbone_findings (tenant, severity);
CREATE INDEX greenbone_findings_cves ON greenbone_findings USING gin (cves);

-- A monitored system has a high or critical network vulnerability, or one that is actively exploited (CISA KEV).
INSERT INTO alert_rules (kind, severity, threshold, for_seconds) VALUES
    ('network_vuln', 'critical', 0, 0);
