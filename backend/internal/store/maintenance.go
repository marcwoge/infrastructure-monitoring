// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package store

import (
	"context"
	"time"
)

// MaintenanceWindow silences notifications for its scope between StartsAt and EndsAt.
type MaintenanceWindow struct {
	ID        int64     `json:"id"`
	Tenant    string    `json:"tenant"` // "" = everything
	Site      string    `json:"site"`
	Host      string    `json:"host"`
	StartsAt  time.Time `json:"startsAt"`
	EndsAt    time.Time `json:"endsAt"`
	Reason    string    `json:"reason"`
	CreatedBy *string   `json:"createdBy"`
	CreatedAt time.Time `json:"createdAt"`
}

// Active reports whether the window is in effect at t.
func (w MaintenanceWindow) Active(t time.Time) bool {
	return !t.Before(w.StartsAt) && t.Before(w.EndsAt)
}

// Covers reports whether the window applies to an alert or system with the given labels.
func (w MaintenanceWindow) Covers(tenant, site, host string) bool {
	switch {
	case w.Tenant == "":
		return true
	case w.Tenant != tenant:
		return false
	case w.Host != "":
		return w.Host == host
	case w.Site != "":
		return w.Site == site
	}
	return true
}

// InMaintenance reports whether any window covers the labels at t.
func InMaintenance(windows []MaintenanceWindow, tenant, site, host string, t time.Time) bool {
	for _, w := range windows {
		if w.Active(t) && w.Covers(tenant, site, host) {
			return true
		}
	}
	return false
}

const maintenanceCols = `m.id, m.tenant, m.site, m.host, m.starts_at, m.ends_at, m.reason, u.username, m.created_at`

func (s *Store) queryMaintenance(ctx context.Context, where string, args ...any) ([]MaintenanceWindow, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+maintenanceCols+` FROM maintenance_windows m
		LEFT JOIN users u ON u.id = m.created_by `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MaintenanceWindow{}
	for rows.Next() {
		var w MaintenanceWindow
		if err := rows.Scan(&w.ID, &w.Tenant, &w.Site, &w.Host, &w.StartsAt, &w.EndsAt, &w.Reason, &w.CreatedBy, &w.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// MaintenanceSince returns all windows that end after t (current, planned and recently ended).
func (s *Store) MaintenanceSince(ctx context.Context, t time.Time) ([]MaintenanceWindow, error) {
	return s.queryMaintenance(ctx, `WHERE m.ends_at > $1 ORDER BY m.starts_at DESC, m.id DESC`, t)
}

func (s *Store) MaintenanceByID(ctx context.Context, id int64) (MaintenanceWindow, error) {
	list, err := s.queryMaintenance(ctx, `WHERE m.id = $1`, id)
	if err != nil {
		return MaintenanceWindow{}, err
	}
	if len(list) == 0 {
		return MaintenanceWindow{}, ErrNotFound
	}
	return list[0], nil
}

func (s *Store) CreateMaintenance(ctx context.Context, w MaintenanceWindow, userID *int64) (int64, error) {
	var id int64
	err := s.pool.QueryRow(ctx, `
		INSERT INTO maintenance_windows (tenant, site, host, starts_at, ends_at, reason, created_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id`,
		w.Tenant, w.Site, w.Host, w.StartsAt, w.EndsAt, w.Reason, userID).Scan(&id)
	return id, mapErr(err)
}

// EndMaintenance ends an active window at t.
func (s *Store) EndMaintenance(ctx context.Context, id int64, t time.Time) error {
	return affected(s.pool.Exec(ctx, `UPDATE maintenance_windows SET ends_at = $2 WHERE id = $1 AND starts_at <= $2 AND ends_at > $2`, id, t))
}

// DeleteMaintenance removes a window that has not started yet.
func (s *Store) DeleteMaintenance(ctx context.Context, id int64, t time.Time) error {
	return affected(s.pool.Exec(ctx, `DELETE FROM maintenance_windows WHERE id = $1 AND starts_at > $2`, id, t))
}
