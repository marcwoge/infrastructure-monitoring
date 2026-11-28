-- SPDX-License-Identifier: AGPL-3.0-only

-- Log alert rules: a log search (same filters as the log explorer) that raises an alert per system when it matches
-- at least threshold entries within window_minutes. Alerts use the rule kind 'log.<id>'.
CREATE TABLE log_rules (
    id             BIGSERIAL PRIMARY KEY,
    name           TEXT NOT NULL,
    filter         JSONB NOT NULL DEFAULT '{}',
    threshold      INTEGER NOT NULL DEFAULT 1 CHECK (threshold BETWEEN 1 AND 1000000),
    window_minutes INTEGER NOT NULL DEFAULT 5 CHECK (window_minutes BETWEEN 1 AND 1440),
    severity       TEXT NOT NULL DEFAULT 'warning' CHECK (severity IN ('info', 'warning', 'critical')),
    enabled        BOOLEAN NOT NULL DEFAULT true,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Extra lines for notifications, e.g. matching log lines of a log rule.
ALTER TABLE alerts ADD COLUMN details TEXT NOT NULL DEFAULT '';
