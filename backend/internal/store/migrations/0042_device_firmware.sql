-- SPDX-License-Identifier: AGPL-3.0-only

-- Firmware inventory and vulnerabilities of devices monitored by extension packages. Packages name vendor, product,
-- model and firmware version of their instances (manifest section device.inventory); the core matches them against
-- the NVD and keeps the result. Systems are named like everywhere else: tenant and host (the instance name).

-- What a device runs, one row per component (a controller reports its managed devices as components; '' = the
-- device itself).
CREATE TABLE device_inventory (
    id            BIGSERIAL PRIMARY KEY,
    tenant        TEXT        NOT NULL,
    host          TEXT        NOT NULL,
    component     TEXT        NOT NULL DEFAULT '',
    extension     TEXT        NOT NULL,
    -- firmware, os, bios, bmc or software
    kind          TEXT        NOT NULL DEFAULT 'firmware',
    vendor        TEXT        NOT NULL DEFAULT '',
    product       TEXT        NOT NULL DEFAULT '',
    model         TEXT        NOT NULL DEFAULT '',
    version       TEXT        NOT NULL,
    serial        TEXT        NOT NULL DEFAULT '',
    hardware      TEXT        NOT NULL DEFAULT '',
    -- the CPE the package names (cpe:2.3:part:vendor:product, '' = Ironwatch's curated mapping decides)
    cpe           TEXT        NOT NULL DEFAULT '',
    first_seen    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen     TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- when the version last changed (first_seen until it does)
    version_since TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- reported by the instance's last poll that had an inventory (false: renamed or gone component, kept for a
    -- while but no longer alerting)
    current       BOOLEAN     NOT NULL DEFAULT true,
    -- the last assessment: pending, assessed, no_cpe (no NVD product known), unknown_product (the NVD has no CVE for
    -- the mapped product at all), unparsed (version not comparable), unavailable (NVD data not loaded), disabled
    -- (matching switched off)
    status        TEXT        NOT NULL DEFAULT 'pending',
    matched_cpe   TEXT        NOT NULL DEFAULT '',
    -- the normalized version that was compared
    match_version TEXT        NOT NULL DEFAULT '',
    -- some NVD entries could not be compared with the version (the findings may be incomplete)
    incomplete    BOOLEAN     NOT NULL DEFAULT false,
    -- the NVD data used is outdated (downloads failed for days)
    stale         BOOLEAN     NOT NULL DEFAULT false,
    assessed_at   TIMESTAMPTZ,
    UNIQUE (tenant, host, component)
);

-- Firmware changes (the detail page shows when the firmware last changed).
CREATE TABLE device_firmware_history (
    id         BIGSERIAL PRIMARY KEY,
    tenant     TEXT        NOT NULL,
    host       TEXT        NOT NULL,
    component  TEXT        NOT NULL DEFAULT '',
    previous   TEXT        NOT NULL,
    version    TEXT        NOT NULL,
    changed_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX device_firmware_history_host ON device_firmware_history (tenant, host, changed_at DESC);

-- The vulnerabilities of the last assessment of an inventory item.
CREATE TABLE device_firmware_vulns (
    item      BIGINT NOT NULL REFERENCES device_inventory (id) ON DELETE CASCADE,
    cve       TEXT   NOT NULL,
    -- critical, high, medium, low or pending, as for the vulnerabilities of the security module
    severity  TEXT   NOT NULL,
    score     REAL   NOT NULL DEFAULT 0,
    -- first version without the vulnerability ('' = not known)
    fixed     TEXT   NOT NULL DEFAULT '',
    title     TEXT   NOT NULL DEFAULT '',
    published TEXT   NOT NULL DEFAULT '',
    -- where the match came from: nvd (CPE match, less reliable than a vendor advisory)
    source    TEXT   NOT NULL DEFAULT 'nvd',
    -- affected only if a condition holds that cannot be checked (e.g. the NVD names hardware models and the device's
    -- model is unknown or not among them by name): shown, but no alert
    possible  BOOLEAN NOT NULL DEFAULT false,
    PRIMARY KEY (item, cve)
);
CREATE INDEX device_firmware_vulns_cve ON device_firmware_vulns (cve);

-- NVD answers per product (cpe:2.3:part:vendor:product), reduced to what the matching needs; kept across restarts
-- and refreshed daily. Only the product name is sent to the NVD, never versions or device names.
CREATE TABLE nvd_products (
    cpe        TEXT        PRIMARY KEY,
    fetched_at TIMESTAMPTZ,
    -- gzip-compressed JSON (see package firmware)
    data       BYTEA,
    error      TEXT        NOT NULL DEFAULT '',
    error_at   TIMESTAMPTZ,
    -- the NVD returned CVEs for the product at least once (a product never seen with results is "unknown")
    seen       BOOLEAN     NOT NULL DEFAULT false,
    -- last time an inventory item needed the product (products nobody needs any more are removed)
    wanted_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- A device runs firmware with a vulnerability that is actively exploited (CISA KEV) or critical with a fix available.
INSERT INTO alert_rules (kind, severity, threshold, for_seconds) VALUES
    ('firmware_vuln', 'critical', 0, 0);
