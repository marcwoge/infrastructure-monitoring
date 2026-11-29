-- SPDX-License-Identifier: AGPL-3.0-only

-- Dashboards users build in the web UI. The panels use the panel model of the dashboards in extension packages
-- (chart, stat, table with their queries); a panel built with the guided editor also keeps its choices ("guided")
-- so the editor can show them again.
--
-- A dashboard is private to its owner until it is shared. Shared with a tenant (slug), it is visible to the users
-- who may see that tenant and shows only that tenant's data; shared without a tenant, it is visible to all users.
-- Whoever looks at a dashboard only ever sees the data of their own tenants: the restriction is applied to every
-- query when it runs, not stored with the dashboard. When the owner is deleted, a shared dashboard stays (admins
-- can edit it); private ones go with the owner.
CREATE TABLE dashboards (
    id         BIGSERIAL PRIMARY KEY,
    owner_id   BIGINT REFERENCES users (id) ON DELETE SET NULL,
    title      TEXT        NOT NULL,
    tenant     TEXT        NOT NULL DEFAULT '',
    shared     BOOLEAN     NOT NULL DEFAULT false,
    panels     JSONB       NOT NULL DEFAULT '[]',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX dashboards_owner ON dashboards (owner_id);

-- private dashboards are removed with their owner
CREATE FUNCTION dashboards_drop_private() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM dashboards WHERE owner_id = OLD.id AND NOT shared;
    RETURN OLD;
END $$;
CREATE TRIGGER users_drop_private_dashboards BEFORE DELETE ON users
    FOR EACH ROW EXECUTE FUNCTION dashboards_drop_private();
