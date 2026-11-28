-- SPDX-License-Identifier: AGPL-3.0-only

-- Log processing rules: masking of personal data and field extraction, applied by agents and collectors
-- before a log line is sent. spec holds scope, action and its settings (see package logproc).
CREATE TABLE log_processing_rules (
    id         BIGSERIAL PRIMARY KEY,
    name       TEXT NOT NULL,
    spec       JSONB NOT NULL,
    enabled    BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
