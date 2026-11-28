-- Security module + lifecycle data: operating system or software out of vendor support (threshold: days before).
INSERT INTO alert_rules (kind, severity, threshold, for_seconds) VALUES
    ('software_eol', 'warning', 30, 0);
