-- SPDX-License-Identifier: AGPL-3.0-only

-- Follow-on faults: a system can depend on another one (set by an administrator; Proxmox/vSphere guests and devices
-- of site collectors are found automatically). While the parent is down, alerts of its dependent systems are marked
-- with the cause and not notified one by one.
ALTER TABLE hosts
    ADD COLUMN parent_tenant TEXT,
    ADD COLUMN parent_host TEXT;

-- "tenant/host" of the system whose failure caused the alert (NULL = own fault); updated every cycle.
ALTER TABLE alerts ADD COLUMN caused_by TEXT;
