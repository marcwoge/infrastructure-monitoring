-- SPDX-License-Identifier: AGPL-3.0-only

-- Daily summary per notification channel: open alerts once a day instead of one message each, for hints that need
-- no immediate action (e.g. end of vendor support). digest_sent_on is the local date of the last summary.
ALTER TABLE notification_channels
    ADD COLUMN digest BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN digest_sent_on DATE;

-- End of vendor support is a lasting state, not an outage: a hint (info) instead of a warning. Only the old
-- default is changed; a severity chosen by an administrator stays.
UPDATE alert_rules SET severity = 'info' WHERE kind = 'software_eol' AND severity = 'warning';
