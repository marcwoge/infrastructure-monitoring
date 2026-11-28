// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package store

import (
	"context"
	"time"
)

// ServiceIgnore marks a service on one system as expected to be down (e.g. networking.service in a Proxmox
// container): it is shown, but neither counted as a problem nor alerted.
type ServiceIgnore struct {
	Tenant    string    `json:"tenant"`
	Host      string    `json:"host"`
	Service   string    `json:"service"`
	CreatedBy string    `json:"createdBy"`
	CreatedAt time.Time `json:"createdAt"`
}

func (s *Store) ListServiceIgnores(ctx context.Context) ([]ServiceIgnore, error) {
	rows, err := s.pool.Query(ctx, `SELECT tenant, host, service, created_by, created_at FROM service_ignores ORDER BY tenant, host, service`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ServiceIgnore{}
	for rows.Next() {
		var i ServiceIgnore
		if err := rows.Scan(&i.Tenant, &i.Host, &i.Service, &i.CreatedBy, &i.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

func (s *Store) AddServiceIgnore(ctx context.Context, i ServiceIgnore) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO service_ignores (tenant, host, service, created_by) VALUES ($1, lower($2), $3, $4)
		ON CONFLICT (tenant, host, service) DO NOTHING`, i.Tenant, i.Host, i.Service, i.CreatedBy)
	return err
}

func (s *Store) DeleteServiceIgnore(ctx context.Context, tenant, host, service string) error {
	return affected(s.pool.Exec(ctx, `DELETE FROM service_ignores WHERE tenant = $1 AND host = lower($2) AND service = $3`, tenant, host, service))
}
