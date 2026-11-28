-- Single sign-on with OpenID Connect: users created by an identity provider.
ALTER TABLE users
    ADD COLUMN source      TEXT NOT NULL DEFAULT 'local' CHECK (source IN ('local', 'oidc')),
    ADD COLUMN external_id TEXT UNIQUE; -- issuer + subject of the identity provider

-- identity providers often use e-mail addresses / UPNs as user names
ALTER TABLE users DROP CONSTRAINT users_username_check;
ALTER TABLE users ADD CONSTRAINT users_username_check CHECK (username ~ '^[a-z0-9][a-z0-9._@-]{1,99}$');
