-- SPDX-License-Identifier: AGPL-3.0-only

-- Tenant for syslog lines from senders that are not configured as a device (#42), per collector
-- ('' = central collector). Site collectors write through the gateway, which always sets the tenant of
-- their token, so for now only the central collector has an entry; the key is the collector so the
-- setting can follow the collectors if that ever changes.
CREATE TABLE collector_syslog_defaults (
    collector  TEXT PRIMARY KEY,
    tenant_id  BIGINT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
