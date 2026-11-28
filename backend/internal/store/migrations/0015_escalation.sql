-- SPDX-License-Identifier: AGPL-3.0-only

-- Escalation: a channel with a delay only receives an alert that is still firing and unacknowledged after that
-- many minutes (e.g. 15 → on-call phone, 60 → team lead). The optional schedule limits when a channel is notified
-- (on-call hours): {"days": [1..7 ISO weekdays, empty = every day], "from": "18:00", "to": "08:00"} in the
-- notification time zone; from = to means the whole day.
ALTER TABLE notification_channels
    ADD COLUMN escalate_after_minutes INTEGER NOT NULL DEFAULT 0 CHECK (escalate_after_minutes BETWEEN 0 AND 10080),
    ADD COLUMN schedule JSONB;

-- Which channel was notified about which alert, and when last (for repeats, escalation and "resolved" messages).
CREATE TABLE alert_notifications (
    alert_id         BIGINT NOT NULL REFERENCES alerts (id) ON DELETE CASCADE,
    channel_id       BIGINT NOT NULL REFERENCES notification_channels (id) ON DELETE CASCADE,
    first_notified_at TIMESTAMPTZ NOT NULL,
    last_notified_at  TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (alert_id, channel_id)
);

-- Alerts that already fired were sent to every channel: keep them from being sent again after the upgrade.
INSERT INTO alert_notifications (alert_id, channel_id, first_notified_at, last_notified_at)
SELECT a.id, c.id, a.last_notified_at, a.last_notified_at
FROM alerts a CROSS JOIN notification_channels c
WHERE a.status = 'firing' AND a.last_notified_at IS NOT NULL;
