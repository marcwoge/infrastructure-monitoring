-- SPDX-License-Identifier: AGPL-3.0-only

-- Baseline rules: a value is unusual for this system at this time of day (compared with the same hour on the last
-- 7 days and on the same weekday last week). The threshold is a factor over the usual value; each rule also needs
-- a fixed minimum distance (see alerting/baseline.go). Warnings only, after 15 minutes (memory: 30 minutes).
ALTER TABLE alerts ADD COLUMN baseline DOUBLE PRECISION;

INSERT INTO alert_rules (kind, severity, threshold, for_seconds) VALUES
    ('cpu_unusual',           'warning', 2,   900),
    ('memory_unusual',        'warning', 1.5, 1800),
    ('disk_io_unusual',       'warning', 2,   900),
    ('network_unusual',       'warning', 3,   900),
    ('check_latency_unusual', 'warning', 3,   900);
