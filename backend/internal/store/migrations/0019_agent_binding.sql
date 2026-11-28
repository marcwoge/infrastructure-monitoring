-- SPDX-License-Identifier: AGPL-3.0-only

-- Agent tokens are shared by all hosts of a tenant. Since 0.1.17 an agent ID is bound to its kind and to a
-- per-agent key on first contact (trust on first use), so one compromised host can no longer fetch the
-- configuration (DSNs, SNMP credentials, extension values) of other hosts or collectors of its tenant.

-- Token types: 'server' tokens cannot fetch site collector configurations and vice versa.
-- Tokens created before keep working for both ('any').
ALTER TABLE agent_tokens ADD COLUMN kind TEXT NOT NULL DEFAULT 'any' CHECK (kind IN ('any', 'server', 'collector'));
ALTER TABLE agent_tokens ALTER COLUMN kind SET DEFAULT 'server';

-- bound:     the agent ID is taken; its kind and (if set) its key must match. false after "reset binding":
--            the next contact binds it anew.
-- key_hash:  SHA-256 of the per-agent key issued on first contact. NULL = bound without key
--            (agents installed before 0.1.17; protected only by its kind until reinstalled).
-- token_id:  the token last used by this agent.
-- Existing agents keep working: they are bound to their current kind, without key.
ALTER TABLE agents ADD COLUMN bound BOOLEAN NOT NULL DEFAULT true;
ALTER TABLE agents ADD COLUMN key_hash BYTEA;
ALTER TABLE agents ADD COLUMN key_issued_at TIMESTAMPTZ;
ALTER TABLE agents ADD COLUMN token_id BIGINT REFERENCES agent_tokens (id) ON DELETE SET NULL;
CREATE INDEX agents_token_idx ON agents (token_id);

-- New installations (no agents yet) require the per-agent key from the start; existing ones switch it on
-- in Settings → Agents once all agents are reinstalled.
INSERT INTO settings (key, value)
SELECT 'agents.require_key', 'true'::jsonb WHERE NOT EXISTS (SELECT 1 FROM agents)
ON CONFLICT (key) DO NOTHING;
