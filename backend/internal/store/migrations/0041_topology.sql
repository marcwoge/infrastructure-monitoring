-- SPDX-License-Identifier: AGPL-3.0-only

-- Topology map: neighbours of SNMP devices (LLDP, CDP; read-only walks by Ironwatch for devices of the central
-- collector, by the runner of a site collector for its devices), links drawn by hand, pinned node positions and
-- dependency suggestions an administrator dismissed.

-- The last walk of a device: when it was handed out (claim), when it reported, and the error ('' = none).
ALTER TABLE devices
    ADD COLUMN topology_claimed_at TIMESTAMPTZ,
    ADD COLUMN topology_walked_at  TIMESTAMPTZ,
    ADD COLUMN topology_error      TEXT NOT NULL DEFAULT '';

-- Neighbours of the last walk (replaced by each report; deleted with the device).
CREATE TABLE topology_neighbors (
    id         BIGSERIAL PRIMARY KEY,
    device_id  BIGINT      NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    protocol   TEXT        NOT NULL CHECK (protocol IN ('lldp', 'cdp')),
    local_port TEXT        NOT NULL DEFAULT '',
    chassis_id TEXT        NOT NULL DEFAULT '',
    port_id    TEXT        NOT NULL DEFAULT '',
    port_desc  TEXT        NOT NULL DEFAULT '',
    sys_name   TEXT        NOT NULL DEFAULT '',
    sys_descr  TEXT        NOT NULL DEFAULT '',
    mgmt_addr  TEXT        NOT NULL DEFAULT '',
    seen_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX topology_neighbors_device ON topology_neighbors (device_id);

-- Links drawn by hand between two systems of the host registry (tenant + host name, like hosts.parent_*).
CREATE TABLE topology_links (
    id         BIGSERIAL PRIMARY KEY,
    a_tenant   TEXT        NOT NULL,
    a_host     TEXT        NOT NULL,
    b_tenant   TEXT        NOT NULL,
    b_host     TEXT        NOT NULL,
    label      TEXT        NOT NULL DEFAULT '',
    created_by TEXT        NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Pinned positions of nodes ("sys:<tenant>/<host>" or "nb:<tenant>/<name>"); shared by all users.
CREATE TABLE topology_positions (
    node       TEXT PRIMARY KEY,
    tenant     TEXT             NOT NULL,
    x          DOUBLE PRECISION NOT NULL,
    y          DOUBLE PRECISION NOT NULL,
    updated_by TEXT             NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ      NOT NULL DEFAULT now()
);

-- Dependency suggestions an administrator dismissed (child and parent node IDs).
CREATE TABLE topology_dismissed (
    child        TEXT        NOT NULL,
    parent       TEXT        NOT NULL,
    tenant       TEXT        NOT NULL,
    dismissed_by TEXT        NOT NULL DEFAULT '',
    dismissed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (child, parent)
);
