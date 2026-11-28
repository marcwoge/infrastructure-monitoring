-- SPDX-License-Identifier: AGPL-3.0-only

-- Windows server roles (agent modules "adds", "windns", "windhcp", "hyperv"):
--   ad_replication      replication from a partner domain controller failed more than once in a row (critical, after
--                       15 minutes; a single failure, e.g. while a partner restarts, does not count)
--   ad_sysvol           the domain controller does not share SYSVOL/NETLOGON (warning, after 30 minutes)
--   dhcp_scope_full     an active DHCP scope has handed out more than 90 % of its addresses (warning, after 10 minutes)
--   dhcp_failover       a DHCP failover relationship is not Normal (warning, after 15 minutes)
--   hyperv_replication  Hyper-V Replica reports a VM's replication health as critical (critical, after 10 minutes)
--   vm_heartbeat        a running VM's heartbeat was lost (warning, after 5 minutes)
--   hyperv_checkpoint   a VM's oldest checkpoint is older than 7 days (info)
--   role_query_failed   the query of an assigned role fails, so its alerts cannot fire (warning, after 30 minutes)
INSERT INTO alert_rules (kind, severity, threshold, for_seconds) VALUES
    ('ad_replication', 'critical', 1, 900),
    ('ad_sysvol', 'warning', 0, 1800),
    ('dhcp_scope_full', 'warning', 90, 600),
    ('dhcp_failover', 'warning', 0, 900),
    ('hyperv_replication', 'critical', 0, 600),
    ('vm_heartbeat', 'warning', 0, 300),
    ('hyperv_checkpoint', 'info', 7, 0),
    ('role_query_failed', 'warning', 0, 1800);
