-- Sign-in with LDAP / Active Directory: users created from the directory.
ALTER TABLE users DROP CONSTRAINT users_source_check;
ALTER TABLE users ADD CONSTRAINT users_source_check CHECK (source IN ('local', 'oidc', 'ldap'));
