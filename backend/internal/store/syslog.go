// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package store

import "context"

// SyslogDefault is the tenant a collector assigns to syslog lines from unknown senders.
type SyslogDefault struct {
	Collector  string `json:"collector"` // '' = central collector
	TenantID   int64  `json:"tenantId"`
	TenantSlug string `json:"tenantSlug"`
}

// SyslogDefaults returns the configured default tenants by collector.
func (s *Store) SyslogDefaults(ctx context.Context) (map[string]SyslogDefault, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT d.collector, d.tenant_id, t.slug FROM collector_syslog_defaults d JOIN tenants t ON t.id = d.tenant_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]SyslogDefault{}
	for rows.Next() {
		var d SyslogDefault
		if err := rows.Scan(&d.Collector, &d.TenantID, &d.TenantSlug); err != nil {
			return nil, err
		}
		out[d.Collector] = d
	}
	return out, rows.Err()
}

// SetSyslogDefault sets (tenantID != nil) or removes the default tenant of a collector.
// An unknown tenant yields ErrInUse.
func (s *Store) SetSyslogDefault(ctx context.Context, collector string, tenantID *int64) error {
	if tenantID == nil {
		_, err := s.pool.Exec(ctx, `DELETE FROM collector_syslog_defaults WHERE collector = $1`, collector)
		return err
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO collector_syslog_defaults (collector, tenant_id) VALUES ($1, $2)
		ON CONFLICT (collector) DO UPDATE SET tenant_id = EXCLUDED.tenant_id, updated_at = now()`, collector, *tenantID)
	return mapErr(err)
}
