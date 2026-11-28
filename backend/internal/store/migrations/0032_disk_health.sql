-- SPDX-License-Identifier: AGPL-3.0-only

-- Disk and RAID health (agent module "diskhealth"):
--   disk_smart        SMART overall health failed or a pre-failure attribute at its threshold (critical, at once)
--   disk_sectors      reallocated or pending sectors (NVMe/Windows: uncorrected media errors) grew within 24 hours (warning)
--   disk_wear         SSD/NVMe endurance used above 90 % (warning)
--   disk_temperature  disk above 60 °C for 10 minutes (warning)
--   raid_degraded     software RAID, ZFS pool or Storage Space lost redundancy or stopped (critical, after 2 minutes)
--   raid_rebuild      an array is being rebuilt (info)
INSERT INTO alert_rules (kind, severity, threshold, for_seconds) VALUES
    ('disk_smart', 'critical', 0, 0),
    ('disk_sectors', 'warning', 0, 0),
    ('disk_wear', 'warning', 90, 0),
    ('disk_temperature', 'warning', 60, 600),
    ('raid_degraded', 'critical', 0, 120),
    ('raid_rebuild', 'info', 0, 0);
