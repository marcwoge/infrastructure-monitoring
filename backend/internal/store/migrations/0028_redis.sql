-- SPDX-License-Identifier: AGPL-3.0-only

-- Redis (agent module "redis"): memory above 90 % of maxmemory for 5 minutes, and a failed RDB snapshot or AOF
-- write (reported at once: writes may be refused and a restart loses data).
INSERT INTO alert_rules (kind, severity, threshold, for_seconds) VALUES
    ('redis_memory', 'warning', 90, 300),
    ('redis_persistence', 'critical', 0, 60);
