-- SPDX-License-Identifier: AGPL-3.0-only

-- Services the agent's updater found on its system (docker, postgres, iis, …), for one-click monitoring.
ALTER TABLE agents ADD COLUMN discovered TEXT[] NOT NULL DEFAULT '{}';
ALTER TABLE agents ADD COLUMN discovered_at TIMESTAMPTZ;
