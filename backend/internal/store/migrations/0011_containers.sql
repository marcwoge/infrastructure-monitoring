-- Docker containers (agent module "docker"): alert when a container stops running.
INSERT INTO alert_rules (kind, severity, threshold, for_seconds) VALUES
    ('container_down', 'warning', 0, 120);
