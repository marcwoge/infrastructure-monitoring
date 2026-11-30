-- SPDX-License-Identifier: AGPL-3.0-only

-- Security score (package posture): one snapshot per day of each tenant's score (host '') and of each of its
-- systems, for the trend chart. deductions maps the categories to the points they took off.
CREATE TABLE security_score_snapshots (
    tenant     TEXT     NOT NULL,
    host       TEXT     NOT NULL DEFAULT '',
    day        DATE     NOT NULL,
    score      SMALLINT NOT NULL,
    systems    INT      NOT NULL DEFAULT 0,
    deductions JSONB    NOT NULL DEFAULT '{}',
    PRIMARY KEY (tenant, host, day)
);
CREATE INDEX security_score_snapshots_day ON security_score_snapshots (day);
