-- SPDX-License-Identifier: AGPL-3.0-only

-- Customer portal: the role "customer" is a read-only role for the staff of a customer. Customers always have a
-- tenant restriction and only reach the portal endpoints (systems, status, open incidents, maintenance, reports of
-- their tenants), never the settings or the operator views.
ALTER TABLE users DROP CONSTRAINT IF EXISTS users_role_check;
ALTER TABLE users ADD CONSTRAINT users_role_check CHECK (role IN ('admin', 'operator', 'viewer', 'customer'));

-- The message for customers and the public about an incident (portal and status pages). Internal details of the
-- alerts are never shown there; without a message a neutral standard text is shown.
ALTER TABLE incidents ADD COLUMN public_message    TEXT NOT NULL DEFAULT '';
ALTER TABLE incidents ADD COLUMN public_message_at TIMESTAMPTZ;

-- Public status pages, one or more per tenant, off until an administrator enables them. A page lists components
-- under public names; a component is one or more monitored objects of the tenant (systems, devices, checks), kept
-- as [{"name": "...", "members": [{"kind": "system|device|check", "name": "..."}]}]. The page is served without
-- login under its slug: random and unguessable unless the administrator picks a readable one.
CREATE TABLE status_pages (
    id           BIGSERIAL PRIMARY KEY,
    tenant_id    BIGINT      NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    slug         TEXT        NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{2,63}$' OR slug ~ '^[A-Za-z0-9_-]{22,64}$'),
    enabled      BOOLEAN     NOT NULL DEFAULT false,
    title        TEXT        NOT NULL,
    description  TEXT        NOT NULL DEFAULT '',
    components   JSONB       NOT NULL DEFAULT '[]',
    history_days INT         NOT NULL DEFAULT 90 CHECK (history_days BETWEEN 0 AND 90),
    logo         BYTEA,
    logo_type    TEXT        NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX status_pages_tenant ON status_pages (tenant_id);
