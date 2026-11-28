-- SPDX-License-Identifier: AGPL-3.0-only

-- Which collector polls an extension instance ('' = the Ironwatch server itself).
ALTER TABLE extension_instances ADD COLUMN collector TEXT NOT NULL DEFAULT '';
