-- SPDX-License-Identifier: AGPL-3.0-only

-- Incidents: firing alerts of the same system (or, with several systems, the same site) that start within a short
-- window, and follow-on faults of a failed system, form one incident. Notifications are sent per incident: one
-- message with all its alerts, later alerts as a rate-limited update, and one all-clear when every alert is resolved.
CREATE TABLE incidents (
    id            BIGSERIAL PRIMARY KEY,
    tenant        TEXT        NOT NULL,
    site          TEXT        NOT NULL DEFAULT '',
    -- host is '' once alerts of several systems belong to the incident
    host          TEXT        NOT NULL DEFAULT '',
    started_at    TIMESTAMPTZ NOT NULL,
    -- when the last alert joined: later alerts join only within the window after it
    last_alert_at TIMESTAMPTZ NOT NULL,
    resolved_at   TIMESTAMPTZ
);
CREATE INDEX incidents_open ON incidents (tenant) WHERE resolved_at IS NULL;

ALTER TABLE alerts ADD COLUMN incident_id BIGINT REFERENCES incidents (id) ON DELETE SET NULL;
CREATE INDEX alerts_incident ON alerts (incident_id) WHERE incident_id IS NOT NULL;

-- When a channel was told (or, if it does not want it, decided not to be told) that a notified alert is resolved.
-- The all-clear of an incident is sent per channel once none of its open alerts concerns that channel; this keeps
-- it from getting lost or sent twice (several instances, incidents switched off or on meanwhile).
ALTER TABLE alert_notifications ADD COLUMN resolved_at TIMESTAMPTZ;
UPDATE alert_notifications n SET resolved_at = coalesce(a.resolved_at, now())
    FROM alerts a WHERE a.id = n.alert_id AND a.status = 'resolved';
CREATE INDEX alert_notifications_unresolved ON alert_notifications (alert_id) WHERE resolved_at IS NULL;
