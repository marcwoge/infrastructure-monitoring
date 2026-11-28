// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package store

import (
	"context"
	"time"
)

type Tenant struct {
	ID           int64     `json:"id"`
	Slug         string    `json:"slug"`
	Name         string    `json:"name"`
	CreatedAt    time.Time `json:"createdAt"`
	ActiveTokens int       `json:"activeTokens"`
}

func (s *Store) ListTenants(ctx context.Context) ([]Tenant, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT t.id, t.slug, t.name, t.created_at,
		       (SELECT count(*) FROM agent_tokens a WHERE a.tenant_id = t.id AND a.revoked_at IS NULL)
		FROM tenants t ORDER BY t.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Tenant{}
	for rows.Next() {
		var t Tenant
		if err := rows.Scan(&t.ID, &t.Slug, &t.Name, &t.CreatedAt, &t.ActiveTokens); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) CreateTenant(ctx context.Context, slug, name string) (Tenant, error) {
	var t Tenant
	err := s.pool.QueryRow(ctx, `INSERT INTO tenants (slug, name) VALUES ($1, $2) RETURNING id, slug, name, created_at`,
		slug, name).Scan(&t.ID, &t.Slug, &t.Name, &t.CreatedAt)
	return t, mapErr(err)
}

func (s *Store) RenameTenant(ctx context.Context, id int64, name string) error {
	return affected(s.pool.Exec(ctx, `UPDATE tenants SET name = $2 WHERE id = $1`, id, name))
}

// DeleteTenant fails with ErrInUse while agent tokens (also revoked ones) reference it.
func (s *Store) DeleteTenant(ctx context.Context, id int64) error {
	return affected(s.pool.Exec(ctx, `DELETE FROM tenants WHERE id = $1`, id))
}

type AgentToken struct {
	ID         int64  `json:"id"`
	TenantID   int64  `json:"tenantId"`
	TenantSlug string `json:"tenantSlug"`
	Name       string `json:"name"`
	Prefix     string `json:"prefix"`
	// Kind: server, collector, or any (tokens created before 0.1.17, valid for both).
	Kind string `json:"kind"`
	// Agents: IDs of the agents that last used this token.
	Agents     []string   `json:"agents"`
	CreatedBy  *string    `json:"createdBy"`
	CreatedAt  time.Time  `json:"createdAt"`
	LastUsedAt *time.Time `json:"lastUsedAt"`
	RevokedAt  *time.Time `json:"revokedAt"`
}

func (s *Store) ListAgentTokens(ctx context.Context) ([]AgentToken, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT a.id, a.tenant_id, t.slug, a.name, a.prefix, a.kind,
		       ARRAY(SELECT g.agent_id FROM agents g WHERE g.token_id = a.id ORDER BY g.agent_id),
		       u.username, a.created_at, a.last_used_at, a.revoked_at
		FROM agent_tokens a JOIN tenants t ON t.id = a.tenant_id LEFT JOIN users u ON u.id = a.created_by
		ORDER BY a.revoked_at IS NOT NULL, a.created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AgentToken{}
	for rows.Next() {
		var a AgentToken
		if err := rows.Scan(&a.ID, &a.TenantID, &a.TenantSlug, &a.Name, &a.Prefix, &a.Kind, &a.Agents, &a.CreatedBy, &a.CreatedAt, &a.LastUsedAt, &a.RevokedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) CreateAgentToken(ctx context.Context, tenantID int64, name, kind string, hash []byte, prefix string, createdBy int64) (int64, error) {
	var id int64
	err := s.pool.QueryRow(ctx, `
		INSERT INTO agent_tokens (tenant_id, name, kind, token_hash, prefix, created_by) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
		tenantID, name, kind, hash, prefix, createdBy).Scan(&id)
	return id, mapErr(err)
}

func (s *Store) RevokeAgentToken(ctx context.Context, id int64) error {
	return affected(s.pool.Exec(ctx, `UPDATE agent_tokens SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL`, id))
}

// TenantForAgentToken resolves an active token to its tenant slug and records the use
// (at most once per minute to keep write load low).
func (s *Store) TenantForAgentToken(ctx context.Context, hash []byte) (string, error) {
	var slug string
	err := s.pool.QueryRow(ctx, `
		-- a data-modifying CTE always runs, even when not referenced
		WITH tok AS (
			UPDATE agent_tokens SET last_used_at = now()
			WHERE token_hash = $1 AND revoked_at IS NULL
			  AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')
			RETURNING tenant_id
		)
		SELECT t.slug FROM agent_tokens a JOIN tenants t ON t.id = a.tenant_id
		WHERE a.token_hash = $1 AND a.revoked_at IS NULL`, hash).Scan(&slug)
	return slug, mapErr(err)
}

// AgentTokenAuth is an active agent token as the agent endpoints see it.
type AgentTokenAuth struct {
	ID     int64
	Tenant string // slug
	Kind   string // server, collector, any
}

// AgentTokenByHash resolves an active token and records its use (like TenantForAgentToken).
func (s *Store) AgentTokenByHash(ctx context.Context, hash []byte) (AgentTokenAuth, error) {
	var a AgentTokenAuth
	err := s.pool.QueryRow(ctx, `
		WITH tok AS (
			UPDATE agent_tokens SET last_used_at = now()
			WHERE token_hash = $1 AND revoked_at IS NULL
			  AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')
			RETURNING tenant_id
		)
		SELECT a.id, t.slug, a.kind FROM agent_tokens a JOIN tenants t ON t.id = a.tenant_id
		WHERE a.token_hash = $1 AND a.revoked_at IS NULL`, hash).Scan(&a.ID, &a.Tenant, &a.Kind)
	return a, mapErr(err)
}
