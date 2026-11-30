// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package store

import (
	"context"
	"encoding/json"
	"time"
)

// StatusMember is a monitored object of the tenant shown as (part of) a component of a status page.
type StatusMember struct {
	Kind string `json:"kind"` // system, device, check
	Name string `json:"name"`
}

// StatusComponent is what a status page shows under a public name: one object or a group of them.
type StatusComponent struct {
	Name    string         `json:"name"`
	Members []StatusMember `json:"members"`
}

// StatusPage is the public status page of a tenant (see migration 0040).
type StatusPage struct {
	ID          int64             `json:"id"`
	TenantID    int64             `json:"tenantId"`
	TenantSlug  string            `json:"tenant"`
	Slug        string            `json:"slug"`
	Enabled     bool              `json:"enabled"`
	Title       string            `json:"title"`
	Description string            `json:"description"`
	Components  []StatusComponent `json:"components"`
	HistoryDays int               `json:"historyDays"`
	HasLogo     bool              `json:"hasLogo"`
	CreatedAt   time.Time         `json:"createdAt"`
	UpdatedAt   time.Time         `json:"updatedAt"`
}

const statusPageCols = `p.id, p.tenant_id, t.slug, p.slug, p.enabled, p.title, p.description, p.components, p.history_days,
	p.logo IS NOT NULL, p.created_at, p.updated_at`

func scanStatusPage(r rowScanner) (StatusPage, error) {
	var p StatusPage
	var comps []byte
	err := r.Scan(&p.ID, &p.TenantID, &p.TenantSlug, &p.Slug, &p.Enabled, &p.Title, &p.Description, &comps, &p.HistoryDays,
		&p.HasLogo, &p.CreatedAt, &p.UpdatedAt)
	if err != nil {
		return p, mapErr(err)
	}
	p.Components = []StatusComponent{}
	if len(comps) > 0 {
		if err := json.Unmarshal(comps, &p.Components); err != nil {
			return p, err
		}
	}
	return p, nil
}

func (s *Store) ListStatusPages(ctx context.Context) ([]StatusPage, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+statusPageCols+` FROM status_pages p JOIN tenants t ON t.id = p.tenant_id ORDER BY t.slug, p.title, p.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []StatusPage{}
	for rows.Next() {
		p, err := scanStatusPage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) StatusPageByID(ctx context.Context, id int64) (StatusPage, error) {
	return scanStatusPage(s.pool.QueryRow(ctx, `SELECT `+statusPageCols+` FROM status_pages p JOIN tenants t ON t.id = p.tenant_id WHERE p.id = $1`, id))
}

// EnabledStatusPage returns the enabled page with the slug (ErrNotFound for unknown and disabled pages alike).
func (s *Store) EnabledStatusPage(ctx context.Context, slug string) (StatusPage, error) {
	return scanStatusPage(s.pool.QueryRow(ctx, `SELECT `+statusPageCols+` FROM status_pages p JOIN tenants t ON t.id = p.tenant_id
		WHERE p.slug = $1 AND p.enabled`, slug))
}

// SaveStatusPage creates (ID 0) or updates a page; ErrConflict when the slug is taken.
func (s *Store) SaveStatusPage(ctx context.Context, p StatusPage) (int64, error) {
	comps, err := json.Marshal(p.Components)
	if err != nil {
		return 0, err
	}
	if p.ID == 0 {
		var id int64
		err := s.pool.QueryRow(ctx, `
			INSERT INTO status_pages (tenant_id, slug, enabled, title, description, components, history_days)
			VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id`,
			p.TenantID, p.Slug, p.Enabled, p.Title, p.Description, comps, p.HistoryDays).Scan(&id)
		return id, mapErr(err)
	}
	return p.ID, affected(s.pool.Exec(ctx, `
		UPDATE status_pages SET tenant_id = $2, slug = $3, enabled = $4, title = $5, description = $6, components = $7,
			history_days = $8, updated_at = now()
		WHERE id = $1`, p.ID, p.TenantID, p.Slug, p.Enabled, p.Title, p.Description, comps, p.HistoryDays))
}

func (s *Store) DeleteStatusPage(ctx context.Context, id int64) error {
	return affected(s.pool.Exec(ctx, `DELETE FROM status_pages WHERE id = $1`, id))
}

// SetStatusPageLogo stores the logo (nil data removes it).
func (s *Store) SetStatusPageLogo(ctx context.Context, id int64, data []byte, contentType string) error {
	return affected(s.pool.Exec(ctx, `UPDATE status_pages SET logo = $2, logo_type = $3, updated_at = now() WHERE id = $1`,
		id, data, contentType))
}

// StatusPageLogo returns the logo of an enabled page (ErrNotFound if it has none).
func (s *Store) StatusPageLogo(ctx context.Context, slug string) ([]byte, string, error) {
	var data []byte
	var ct string
	err := s.pool.QueryRow(ctx, `SELECT logo, logo_type FROM status_pages WHERE slug = $1 AND enabled AND logo IS NOT NULL`, slug).Scan(&data, &ct)
	return data, ct, mapErr(err)
}
