-- SPDX-License-Identifier: AGPL-3.0-only

-- Publisher signatures of the extension catalog: how a package was checked when it was installed from the catalog
-- ('' = uploaded or installed before signatures; 'builtin', 'verified', 'unsigned') and the trusted publisher key
-- that signed the catalog (name of the key).
ALTER TABLE extensions
    ADD COLUMN signature TEXT NOT NULL DEFAULT '',
    ADD COLUMN publisher TEXT NOT NULL DEFAULT '';

-- The catalog offers a newer version of an installed package: notified once per version (warning, not repeated).
INSERT INTO alert_rules (kind, severity, threshold, for_seconds) VALUES
    ('extension_update', 'warning', 0, 0);
