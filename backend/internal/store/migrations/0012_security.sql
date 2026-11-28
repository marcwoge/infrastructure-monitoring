-- Security module: alert on Wazuh security events from level 12 ("high importance") on.
INSERT INTO alert_rules (kind, severity, threshold, for_seconds) VALUES
    ('security_event', 'critical', 12, 0);
