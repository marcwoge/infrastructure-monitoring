// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package store

import (
	"context"
	"encoding/json"
	"time"
)

// Dashboard is a dashboard a user built in the web UI. Panels holds the panels in the format of the dashboards of
// extension packages (see extensions.Panel), plus the choices of the guided editor; the server package checks it.
type Dashboard struct {
	ID        int64           `json:"id"`
	OwnerID   *int64          `json:"ownerId"` // nil: the owner was deleted (shared dashboards stay)
	OwnerName string          `json:"ownerName"`
	Title     string          `json:"title"`
	Tenant    string          `json:"tenant"` // "" = no tenant
	Shared    bool            `json:"shared"`
	Panels    json.RawMessage `json:"panels"`
	CreatedAt time.Time       `json:"createdAt"`
	UpdatedAt time.Time       `json:"updatedAt"`
}

const dashboardColumns = `d.id, d.owner_id, COALESCE(NULLIF(u.display_name, ''), u.username, ''), d.title, d.tenant, d.shared,
	d.panels, d.created_at, d.updated_at`

func scanDashboard(r interface{ Scan(...any) error }) (Dashboard, error) {
	var d Dashboard
	err := r.Scan(&d.ID, &d.OwnerID, &d.OwnerName, &d.Title, &d.Tenant, &d.Shared, &d.Panels, &d.CreatedAt, &d.UpdatedAt)
	return d, err
}

// ListDashboards returns the dashboards a user owns plus all shared ones; the caller decides which of the shared
// ones the user may see (tenant).
func (s *Store) ListDashboards(ctx context.Context, userID int64) ([]Dashboard, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+dashboardColumns+`
		FROM dashboards d LEFT JOIN users u ON u.id = d.owner_id
		WHERE d.owner_id = $1 OR d.shared ORDER BY lower(d.title), d.id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Dashboard{}
	for rows.Next() {
		d, err := scanDashboard(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) GetDashboard(ctx context.Context, id int64) (Dashboard, error) {
	d, err := scanDashboard(s.pool.QueryRow(ctx, `SELECT `+dashboardColumns+`
		FROM dashboards d LEFT JOIN users u ON u.id = d.owner_id WHERE d.id = $1`, id))
	return d, mapErr(err)
}

// CreateDashboard stores a new dashboard owned by d.OwnerID.
func (s *Store) CreateDashboard(ctx context.Context, d Dashboard) (int64, error) {
	var id int64
	err := s.pool.QueryRow(ctx, `INSERT INTO dashboards (owner_id, title, tenant, shared, panels)
		VALUES ($1, $2, $3, $4, $5) RETURNING id`, d.OwnerID, d.Title, d.Tenant, d.Shared, d.Panels).Scan(&id)
	return id, mapErr(err)
}

// UpdateDashboard replaces title, tenant, sharing and panels; an owner is only set where there is none.
func (s *Store) UpdateDashboard(ctx context.Context, d Dashboard) error {
	return affected(s.pool.Exec(ctx, `UPDATE dashboards SET title = $2, tenant = $3, shared = $4, panels = $5,
		owner_id = COALESCE(owner_id, $6), updated_at = now()
		WHERE id = $1`, d.ID, d.Title, d.Tenant, d.Shared, d.Panels, d.OwnerID))
}

func (s *Store) DeleteDashboard(ctx context.Context, id int64) error {
	return affected(s.pool.Exec(ctx, `DELETE FROM dashboards WHERE id = $1`, id))
}
