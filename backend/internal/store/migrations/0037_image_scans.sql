-- SPDX-License-Identifier: AGPL-3.0-only

-- Container image scanning with Trivy (agent module "imagescan"). The root helper of a Linux agent reports the local
-- Docker images with the containers using them, scans new, changed and outdated images with the trivy installed on
-- the system and sends the reports. Systems are named like everywhere else: tenant and host (the agent ID).

-- The last report of each system: whether trivy and Docker are there (status ok, trivy_missing, docker_missing).
CREATE TABLE image_scan_hosts (
    tenant        TEXT        NOT NULL,
    host          TEXT        NOT NULL,
    status        TEXT        NOT NULL,
    trivy_version TEXT        NOT NULL DEFAULT '',
    reported_at   TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant, host)
);

-- The images on a system, by image ID (sha256 of the image configuration: another ID = another image, scanned anew).
CREATE TABLE container_images (
    id              BIGSERIAL PRIMARY KEY,
    tenant          TEXT        NOT NULL,
    host            TEXT        NOT NULL,
    image_id        TEXT        NOT NULL,
    tags            TEXT[]      NOT NULL DEFAULT '{}',
    digests         TEXT[]      NOT NULL DEFAULT '{}',
    -- containers created from the image: [{"name": "web", "running": true}]
    containers      JSONB       NOT NULL DEFAULT '[]',
    running         BOOLEAN     NOT NULL DEFAULT false,
    first_seen      TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen       TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- when Ironwatch last asked the helper to scan the image: reports are accepted only then, and an image asked for is
    -- not asked for again for a while (a lost report does not make the helper scan it on every run)
    scan_requested_at TIMESTAMPTZ,
    -- last scan (NULL = not yet scanned); scan_error: timeout or failed ('' = the report was accepted)
    scanned_at      TIMESTAMPTZ,
    scan_error      TEXT        NOT NULL DEFAULT '',
    os              TEXT        NOT NULL DEFAULT '',
    trivy_version   TEXT        NOT NULL DEFAULT '',
    -- software bill of materials (CycloneDX JSON, gzip)
    sbom            BYTEA,
    sbom_components INT         NOT NULL DEFAULT 0,
    UNIQUE (tenant, host, image_id)
);

-- The vulnerabilities of the last scan of an image.
CREATE TABLE container_image_vulns (
    image     BIGINT NOT NULL REFERENCES container_images (id) ON DELETE CASCADE,
    cve       TEXT   NOT NULL,
    pkg       TEXT   NOT NULL,
    installed TEXT   NOT NULL,
    fixed     TEXT   NOT NULL DEFAULT '',
    -- critical, high, medium, low or pending (Trivy: UNKNOWN), as for the vulnerabilities of the security module
    severity  TEXT   NOT NULL,
    score     REAL   NOT NULL DEFAULT 0,
    title     TEXT   NOT NULL DEFAULT '',
    reference TEXT   NOT NULL DEFAULT '',
    published TEXT   NOT NULL DEFAULT '',
    PRIMARY KEY (image, cve, pkg, installed)
);
CREATE INDEX container_image_vulns_cve ON container_image_vulns (cve);

-- A running container uses an image with a critical or actively exploited (CISA KEV) vulnerability.
INSERT INTO alert_rules (kind, severity, threshold, for_seconds) VALUES
    ('image_vuln', 'critical', 0, 0);
