-- SPDX-License-Identifier: AGPL-3.0-only

-- Tenants a user may see (NULL = all tenants and the platform itself; admins always see all).
ALTER TABLE users ADD COLUMN tenants TEXT[];

-- Saved log searches per user.
CREATE TABLE saved_searches (
    id         BIGSERIAL PRIMARY KEY,
    user_id    BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    params     JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (user_id, name)
);
