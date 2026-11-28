-- SPDX-License-Identifier: AGPL-3.0-only

-- Web servers (agent modules "apache" and "nginx"): alert when more than 10 % of the requests of the last
-- 10 minutes failed with a server error (5xx), for 5 minutes.
INSERT INTO alert_rules (kind, severity, threshold, for_seconds) VALUES
    ('web_errors', 'warning', 10, 300);
