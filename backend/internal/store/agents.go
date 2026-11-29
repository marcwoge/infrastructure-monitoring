// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

// ---------- agents ----------

type Agent struct {
	ID           int64     `json:"id"`
	Tenant       string    `json:"tenant"`
	AgentID      string    `json:"agentId"`
	Name         string    `json:"name"`
	Kind         string    `json:"kind"`
	OS           string    `json:"os"`
	Site         string    `json:"site"`
	Version      string    `json:"version"`
	FirstSeen    time.Time `json:"firstSeen"`
	LastContact  time.Time `json:"lastContact"`
	ConfigHash   string    `json:"configHash"`
	ConfigStatus string    `json:"configStatus"`
	ConfigError  *string   `json:"configError"`
	// Discovered: services the agent found on its system (agentcfg.Services), reported by its updater.
	Discovered   []string   `json:"discovered"`
	DiscoveredAt *time.Time `json:"discoveredAt"`
	// Binding (trust on first use): Bound = the agent ID belongs to one installation; HasKey = that
	// installation proves it with its per-agent key (agents since 0.1.17). TokenID: the token last used.
	Bound       bool       `json:"bound"`
	HasKey      bool       `json:"hasKey"`
	KeyIssuedAt *time.Time `json:"keyIssuedAt"`
	TokenID     *int64     `json:"tokenId"`
}

const agentCols = `id, tenant, agent_id, name, kind, os, site, version, first_seen, last_contact, config_hash, config_status, config_error,
	discovered, discovered_at, bound, key_hash IS NOT NULL, key_issued_at, token_id`

func scanAgent(r rowScanner) (Agent, error) {
	var a Agent
	err := r.Scan(&a.ID, &a.Tenant, &a.AgentID, &a.Name, &a.Kind, &a.OS, &a.Site, &a.Version,
		&a.FirstSeen, &a.LastContact, &a.ConfigHash, &a.ConfigStatus, &a.ConfigError, &a.Discovered, &a.DiscoveredAt,
		&a.Bound, &a.HasKey, &a.KeyIssuedAt, &a.TokenID)
	return a, mapErr(err)
}

// UpsertAgent registers an agent or refreshes its self-reported data. The kind of an existing agent
// changes only through ClaimAgent.
func (s *Store) UpsertAgent(ctx context.Context, a Agent) (Agent, error) {
	return scanAgent(s.pool.QueryRow(ctx, `
		INSERT INTO agents (tenant, agent_id, name, kind, os, site, version, token_id) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (tenant, agent_id) DO UPDATE SET
			name = EXCLUDED.name, os = EXCLUDED.os, site = EXCLUDED.site, version = EXCLUDED.version,
			token_id = COALESCE(EXCLUDED.token_id, agents.token_id), last_contact = now()
		RETURNING `+agentCols,
		a.Tenant, a.AgentID, a.Name, a.Kind, a.OS, a.Site, a.Version, a.TokenID))
}

// AgentBinding is what an agent ID is bound to.
type AgentBinding struct {
	Bound   bool
	Kind    string
	KeyHash []byte // nil: bound without key (agents installed before 0.1.17)
}

// AgentBinding returns the binding of an agent ID; ErrNotFound if the ID never contacted Ironwatch.
func (s *Store) AgentBinding(ctx context.Context, tenant, agentID string) (AgentBinding, error) {
	var b AgentBinding
	err := s.pool.QueryRow(ctx, `SELECT bound, kind, key_hash FROM agents WHERE tenant = $1 AND agent_id = $2`, tenant, agentID).
		Scan(&b.Bound, &b.Kind, &b.KeyHash)
	return b, mapErr(err)
}

// ClaimAgent binds an agent ID to its kind and a key hash (nil: no key). It succeeds only while the ID is
// unknown, released (ResetAgentBinding), or bound without key to the same kind (an agent installed before
// 0.1.17 gets its key). Otherwise – e.g. another request claimed it first – it returns ErrConflict.
func (s *Store) ClaimAgent(ctx context.Context, tenant, agentID, kind string, keyHash []byte, tokenID int64) error {
	err := affected(s.pool.Exec(ctx, `
		INSERT INTO agents (tenant, agent_id, name, kind, bound, key_hash, key_issued_at, token_id)
		VALUES ($1, $2, $2, $3, true, $4::bytea, CASE WHEN $4::bytea IS NULL THEN NULL ELSE now() END, $5)
		ON CONFLICT (tenant, agent_id) DO UPDATE SET
			kind = EXCLUDED.kind, bound = true, key_hash = EXCLUDED.key_hash,
			key_issued_at = EXCLUDED.key_issued_at, token_id = EXCLUDED.token_id
		WHERE NOT agents.bound OR (agents.key_hash IS NULL AND agents.kind = EXCLUDED.kind)`,
		tenant, agentID, kind, keyHash, tokenID))
	if errors.Is(err, ErrNotFound) {
		return ErrConflict
	}
	return err
}

// ResetAgentBinding releases an agent ID: the next installation that contacts Ironwatch with it binds it
// anew (with a new key and possibly another kind).
func (s *Store) ResetAgentBinding(ctx context.Context, id int64) error {
	return affected(s.pool.Exec(ctx, `UPDATE agents SET bound = false, key_hash = NULL, key_issued_at = NULL WHERE id = $1`, id))
}

// SetAgentDiscovered stores the services an agent reported.
func (s *Store) SetAgentDiscovered(ctx context.Context, id int64, found []string) error {
	return affected(s.pool.Exec(ctx, `UPDATE agents SET discovered = $2, discovered_at = now() WHERE id = $1`, id, found))
}

// AgentByID returns one agent.
func (s *Store) AgentByID(ctx context.Context, id int64) (Agent, error) {
	return scanAgent(s.pool.QueryRow(ctx, `SELECT `+agentCols+` FROM agents WHERE id = $1`, id))
}

// AgentByName returns the agent with the given agent ID (host name) of a tenant.
func (s *Store) AgentByName(ctx context.Context, tenant, agentID string) (Agent, error) {
	return scanAgent(s.pool.QueryRow(ctx, `SELECT `+agentCols+` FROM agents WHERE tenant = $1 AND agent_id = $2`, tenant, agentID))
}

// AgentConfigServed records the config hash sent and the status the agent reported.
func (s *Store) AgentConfigServed(ctx context.Context, id int64, hash, status string, errMsg *string) error {
	return affected(s.pool.Exec(ctx, `
		UPDATE agents SET config_hash = $2,
			config_status = CASE WHEN $3 = '' THEN config_status ELSE $3 END,
			config_error  = CASE WHEN $3 = '' THEN config_error ELSE $4 END,
			last_contact = now()
		WHERE id = $1`, id, hash, status, errMsg))
}

func (s *Store) ListAgents(ctx context.Context) ([]Agent, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+agentCols+` FROM agents ORDER BY tenant, kind, agent_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Agent{}
	for rows.Next() {
		a, err := scanAgent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) DeleteAgent(ctx context.Context, id int64) error {
	// with the agent go the images its image scan helper reported (and so their findings and alerts)
	return affected(s.pool.Exec(ctx, `
		WITH a AS (DELETE FROM agents WHERE id = $1 RETURNING tenant, agent_id),
			i AS (DELETE FROM container_images c USING a WHERE c.tenant = a.tenant AND c.host = a.agent_id),
			h AS (DELETE FROM image_scan_hosts x USING a WHERE x.tenant = a.tenant AND x.host = a.agent_id)
		SELECT 1 FROM a`, id))
}

// ---------- profiles ----------

type Profile struct {
	ID        int64           `json:"id"`
	Name      string          `json:"name"`
	TenantID  *int64          `json:"tenantId"`
	OS        string          `json:"os"`
	Site      string          `json:"site"`
	Hosts     []string        `json:"hosts"`
	Modules   json.RawMessage `json:"modules"`
	Secret    []byte          `json:"-"`
	HasSecret bool            `json:"hasSecret"`
	Enabled   bool            `json:"enabled"`
	UpdatedAt time.Time       `json:"updatedAt"`
	// SealSecret (on save) seals the secret for the row ID; it replaces Secret.
	SealSecret SealFunc `json:"-"`
}

const profileCols = `id, name, tenant_id, os, site, hosts, modules, secret, enabled, updated_at`

func scanProfile(r rowScanner) (Profile, error) {
	var p Profile
	err := r.Scan(&p.ID, &p.Name, &p.TenantID, &p.OS, &p.Site, &p.Hosts, &p.Modules, &p.Secret, &p.Enabled, &p.UpdatedAt)
	p.HasSecret = len(p.Secret) > 0
	return p, mapErr(err)
}

func (s *Store) ListProfiles(ctx context.Context) ([]Profile, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+profileCols+` FROM agent_profiles ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Profile{}
	for rows.Next() {
		p, err := scanProfile(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) ProfileByID(ctx context.Context, id int64) (Profile, error) {
	return scanProfile(s.pool.QueryRow(ctx, `SELECT `+profileCols+` FROM agent_profiles WHERE id = $1`, id))
}

// SaveProfile creates (ID 0) or updates a profile. A nil Secret keeps the stored one.
func (s *Store) SaveProfile(ctx context.Context, p Profile) (int64, error) {
	if p.Hosts == nil {
		p.Hosts = []string{}
	}
	if p.ID == 0 {
		id, err := s.newID(ctx, TableProfiles)
		if err != nil {
			return 0, err
		}
		secret, err := sealWith(p.SealSecret, id, p.Secret)
		if err != nil {
			return 0, err
		}
		_, err = s.pool.Exec(ctx, `
			INSERT INTO agent_profiles (id, name, tenant_id, os, site, hosts, modules, secret, enabled)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
			id, p.Name, p.TenantID, p.OS, p.Site, p.Hosts, p.Modules, secret, p.Enabled)
		return id, mapErr(err)
	}
	secret, err := sealWith(p.SealSecret, p.ID, p.Secret)
	if err != nil {
		return 0, err
	}
	return p.ID, affected(s.pool.Exec(ctx, `
		UPDATE agent_profiles SET name = $2, tenant_id = $3, os = $4, site = $5, hosts = $6, modules = $7,
			secret = COALESCE($8, secret), enabled = $9, updated_at = now()
		WHERE id = $1`, p.ID, p.Name, p.TenantID, p.OS, p.Site, p.Hosts, p.Modules, secret, p.Enabled))
}

func (s *Store) DeleteProfile(ctx context.Context, id int64) error {
	return affected(s.pool.Exec(ctx, `DELETE FROM agent_profiles WHERE id = $1`, id))
}

// ---------- devices ----------

type Device struct {
	ID          int64     `json:"id"`
	TenantID    int64     `json:"tenantId"`
	TenantSlug  string    `json:"tenantSlug"`
	Name        string    `json:"name"`
	Address     string    `json:"address"`
	Collector   string    `json:"collector"`
	Site        string    `json:"site"`
	Modules     string    `json:"modules"`
	SNMPVersion string    `json:"snmpVersion"`
	Secret      []byte    `json:"-"`
	HasSecret   bool      `json:"hasSecret"`
	Enabled     bool      `json:"enabled"`
	CreatedAt   time.Time `json:"createdAt"`
	// SealSecret (on save) seals the secret for the row ID; it replaces Secret.
	SealSecret SealFunc `json:"-"`
}

const deviceCols = `d.id, d.tenant_id, t.slug, d.name, d.address, d.collector, d.site, d.modules, d.snmp_version, d.secret, d.enabled, d.created_at`

func scanDevice(r rowScanner) (Device, error) {
	var d Device
	err := r.Scan(&d.ID, &d.TenantID, &d.TenantSlug, &d.Name, &d.Address, &d.Collector, &d.Site, &d.Modules, &d.SNMPVersion, &d.Secret, &d.Enabled, &d.CreatedAt)
	d.HasSecret = len(d.Secret) > 0
	return d, mapErr(err)
}

func (s *Store) ListDevices(ctx context.Context) ([]Device, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+deviceCols+` FROM devices d JOIN tenants t ON t.id = d.tenant_id ORDER BY t.slug, d.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Device{}
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) DeviceByID(ctx context.Context, id int64) (Device, error) {
	return scanDevice(s.pool.QueryRow(ctx, `SELECT `+deviceCols+` FROM devices d JOIN tenants t ON t.id = d.tenant_id WHERE d.id = $1`, id))
}

// SaveDevice creates (ID 0) or updates a device. A nil Secret keeps the stored one.
func (s *Store) SaveDevice(ctx context.Context, d Device) (int64, error) {
	if d.ID == 0 {
		id, err := s.newID(ctx, TableDevices)
		if err != nil {
			return 0, err
		}
		secret, err := sealWith(d.SealSecret, id, d.Secret)
		if err != nil {
			return 0, err
		}
		_, err = s.pool.Exec(ctx, `
			INSERT INTO devices (id, tenant_id, name, address, collector, site, modules, snmp_version, secret, enabled)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
			id, d.TenantID, d.Name, d.Address, d.Collector, d.Site, d.Modules, d.SNMPVersion, secret, d.Enabled)
		return id, mapErr(err)
	}
	secret, err := sealWith(d.SealSecret, d.ID, d.Secret)
	if err != nil {
		return 0, err
	}
	return d.ID, affected(s.pool.Exec(ctx, `
		UPDATE devices SET tenant_id = $2, name = $3, address = $4, collector = $5, site = $6, modules = $7,
			snmp_version = $8, secret = COALESCE($9, secret), enabled = $10
		WHERE id = $1`, d.ID, d.TenantID, d.Name, d.Address, d.Collector, d.Site, d.Modules, d.SNMPVersion, secret, d.Enabled))
}

func (s *Store) DeleteDevice(ctx context.Context, id int64) error {
	return affected(s.pool.Exec(ctx, `DELETE FROM devices WHERE id = $1`, id))
}

// ---------- checks ----------

type Check struct {
	ID         int64     `json:"id"`
	TenantID   int64     `json:"tenantId"`
	TenantSlug string    `json:"tenantSlug"`
	Name       string    `json:"name"`
	Type       string    `json:"type"`
	Target     string    `json:"target"`
	Collector  string    `json:"collector"`
	Enabled    bool      `json:"enabled"`
	CreatedAt  time.Time `json:"createdAt"`
}

const checkCols = `c.id, c.tenant_id, t.slug, c.name, c.type, c.target, c.collector, c.enabled, c.created_at`

func scanCheck(r rowScanner) (Check, error) {
	var c Check
	err := r.Scan(&c.ID, &c.TenantID, &c.TenantSlug, &c.Name, &c.Type, &c.Target, &c.Collector, &c.Enabled, &c.CreatedAt)
	return c, mapErr(err)
}

func (s *Store) ListChecks(ctx context.Context) ([]Check, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+checkCols+` FROM checks c JOIN tenants t ON t.id = c.tenant_id ORDER BY t.slug, c.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Check{}
	for rows.Next() {
		c, err := scanCheck(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) SaveCheck(ctx context.Context, c Check) (int64, error) {
	if c.ID == 0 {
		err := s.pool.QueryRow(ctx, `
			INSERT INTO checks (tenant_id, name, type, target, collector, enabled) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
			c.TenantID, c.Name, c.Type, c.Target, c.Collector, c.Enabled).Scan(&c.ID)
		return c.ID, mapErr(err)
	}
	return c.ID, affected(s.pool.Exec(ctx, `
		UPDATE checks SET tenant_id = $2, name = $3, type = $4, target = $5, collector = $6, enabled = $7 WHERE id = $1`,
		c.ID, c.TenantID, c.Name, c.Type, c.Target, c.Collector, c.Enabled))
}

func (s *Store) DeleteCheck(ctx context.Context, id int64) error {
	return affected(s.pool.Exec(ctx, `DELETE FROM checks WHERE id = $1`, id))
}
