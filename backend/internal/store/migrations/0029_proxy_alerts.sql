-- SPDX-License-Identifier: AGPL-3.0-only

-- Reverse proxies (agent modules "haproxy", "traefik" and "caddy"): a backend without any usable server
-- (critical, after 2 minutes) and a single server failing its health check (warning, after 5 minutes).
INSERT INTO alert_rules (kind, severity, threshold, for_seconds) VALUES
    ('proxy_backend_down', 'critical', 0, 120),
    ('proxy_server_down', 'warning', 0, 300);
