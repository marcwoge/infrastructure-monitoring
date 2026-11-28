-- SPDX-License-Identifier: AGPL-3.0-only

-- Systems removed by an administrator. The host registry is filled from the metrics of the last 24 hours, so a
-- system removed shortly after it went offline came back a minute later (and alerted again). It now only comes
-- back when it sends data after its removal.
CREATE TABLE removed_hosts (
    tenant     TEXT NOT NULL,
    host       TEXT NOT NULL,
    removed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant, host)
);
