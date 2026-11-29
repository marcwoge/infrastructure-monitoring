// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package store

import (
	"context"
	"encoding/json"
	"time"
)

// ExtensionRecord is an installed extension package.
type ExtensionRecord struct {
	ID          string    `json:"id"`
	Version     string    `json:"version"`
	Manifest    string    `json:"-"`
	Source      string    `json:"source"`
	Enabled     bool      `json:"enabled"`
	InstalledAt time.Time `json:"installedAt"`
	UpdatedAt   time.Time `json:"updatedAt"`
	// Signature: how the catalog was checked when the package was installed from it ("" = uploaded; "builtin",
	// "verified", "unsigned"); Publisher names the trusted key that signed it.
	Signature string `json:"signature"`
	Publisher string `json:"publisher"`
}

func (s *Store) ListExtensions(ctx context.Context) ([]ExtensionRecord, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, version, manifest, source, enabled, installed_at, updated_at, signature, publisher FROM extensions ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ExtensionRecord{}
	for rows.Next() {
		var e ExtensionRecord
		if err := rows.Scan(&e.ID, &e.Version, &e.Manifest, &e.Source, &e.Enabled, &e.InstalledAt, &e.UpdatedAt, &e.Signature, &e.Publisher); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// SaveExtension installs or upgrades a package and keeps alert rule settings of
// unchanged alerts. rules maps rule kinds to their defaults.
func (s *Store) SaveExtension(ctx context.Context, e ExtensionRecord, rules []Rule) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `
		INSERT INTO extensions (id, version, manifest, source, signature, publisher) VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (id) DO UPDATE SET version = EXCLUDED.version, manifest = EXCLUDED.manifest,
			source = EXCLUDED.source, signature = EXCLUDED.signature, publisher = EXCLUDED.publisher, updated_at = now()`,
		e.ID, e.Version, e.Manifest, e.Source, e.Signature, e.Publisher); err != nil {
		return mapErr(err)
	}
	kinds := make([]string, 0, len(rules))
	for _, r := range rules {
		kinds = append(kinds, r.Kind)
		if _, err := tx.Exec(ctx, `
			INSERT INTO alert_rules (kind, enabled, severity, threshold, for_seconds) VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (kind) DO NOTHING`, r.Kind, r.Enabled, r.Severity, r.Threshold, r.ForSeconds); err != nil {
			return err
		}
	}
	// alerts removed from the package: drop their rules and close their alerts
	prefix := "ext." + e.ID + ".%"
	if _, err := tx.Exec(ctx, `UPDATE alerts SET status = 'resolved', resolved_at = now()
		WHERE status <> 'resolved' AND rule_kind LIKE $1 AND NOT (rule_kind = ANY($2))`, prefix, kinds); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM alert_rules WHERE kind LIKE $1 AND NOT (kind = ANY($2))`, prefix, kinds); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) SetExtensionEnabled(ctx context.Context, id string, enabled bool) error {
	return affected(s.pool.Exec(ctx, `UPDATE extensions SET enabled = $2, updated_at = now() WHERE id = $1`, id, enabled))
}

// DeleteExtension removes a package, its instances, alert rules and open alerts.
func (s *Store) DeleteExtension(ctx context.Context, id string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	prefix := "ext." + id + ".%"
	if _, err := tx.Exec(ctx, `UPDATE alerts SET status = 'resolved', resolved_at = now() WHERE status <> 'resolved' AND rule_kind LIKE $1`, prefix); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM alert_rules WHERE kind LIKE $1`, prefix); err != nil {
		return err
	}
	if err := affected(tx.Exec(ctx, `DELETE FROM extensions WHERE id = $1`, id)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ExtensionInstance is a device or service monitored through an extension.
type ExtensionInstance struct {
	ID          int64             `json:"id"`
	ExtensionID string            `json:"extensionId"`
	TenantID    int64             `json:"tenantId"`
	TenantSlug  string            `json:"tenantSlug"`
	Name        string            `json:"name"`
	Site        string            `json:"site"`
	Collector   string            `json:"collector"` // '' = polled by the Ironwatch server
	Settings    map[string]string `json:"settings"`
	Secret      []byte            `json:"-"`
	HasSecret   bool              `json:"hasSecret"`
	Enabled     bool              `json:"enabled"`
	LastRunAt   *time.Time        `json:"lastRunAt"`
	LastUp      *bool             `json:"lastUp"`
	LastError   *string           `json:"lastError"`
	CreatedAt   time.Time         `json:"createdAt"`
	// SealSecret (on save) seals the secret for the row ID; it replaces Secret.
	SealSecret SealFunc `json:"-"`
}

const instanceCols = `i.id, i.extension_id, i.tenant_id, t.slug, i.name, i.site, i.collector, i.settings, i.secret, i.enabled,
	i.last_run_at, i.last_up, i.last_error, i.created_at`

func scanInstance(r rowScanner) (ExtensionInstance, error) {
	var i ExtensionInstance
	var settings []byte
	err := r.Scan(&i.ID, &i.ExtensionID, &i.TenantID, &i.TenantSlug, &i.Name, &i.Site, &i.Collector, &settings, &i.Secret, &i.Enabled,
		&i.LastRunAt, &i.LastUp, &i.LastError, &i.CreatedAt)
	if err != nil {
		return i, mapErr(err)
	}
	i.Settings = map[string]string{}
	_ = json.Unmarshal(settings, &i.Settings)
	i.HasSecret = len(i.Secret) > 0
	return i, nil
}

func (s *Store) ListExtensionInstances(ctx context.Context) ([]ExtensionInstance, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+instanceCols+` FROM extension_instances i JOIN tenants t ON t.id = i.tenant_id ORDER BY t.slug, i.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ExtensionInstance{}
	for rows.Next() {
		i, err := scanInstance(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

func (s *Store) ExtensionInstanceByID(ctx context.Context, id int64) (ExtensionInstance, error) {
	return scanInstance(s.pool.QueryRow(ctx, `SELECT `+instanceCols+` FROM extension_instances i JOIN tenants t ON t.id = i.tenant_id WHERE i.id = $1`, id))
}

// ExtensionInstanceByHost finds the instance shown as host name in a tenant.
func (s *Store) ExtensionInstanceByHost(ctx context.Context, tenant, name string) (ExtensionInstance, error) {
	return scanInstance(s.pool.QueryRow(ctx, `SELECT `+instanceCols+` FROM extension_instances i JOIN tenants t ON t.id = i.tenant_id
		WHERE t.slug = $1 AND i.name = $2`, tenant, name))
}

// SaveExtensionInstance creates (ID 0) or updates an instance. A nil Secret keeps the stored one.
func (s *Store) SaveExtensionInstance(ctx context.Context, i ExtensionInstance) (int64, error) {
	settings, _ := json.Marshal(i.Settings)
	if i.ID == 0 {
		id, err := s.newID(ctx, TableExtensions)
		if err != nil {
			return 0, err
		}
		secret, err := sealWith(i.SealSecret, id, i.Secret)
		if err != nil {
			return 0, err
		}
		_, err = s.pool.Exec(ctx, `
			INSERT INTO extension_instances (id, extension_id, tenant_id, name, site, settings, secret, enabled, collector)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
			id, i.ExtensionID, i.TenantID, i.Name, i.Site, settings, secret, i.Enabled, i.Collector)
		return id, mapErr(err)
	}
	secret, err := sealWith(i.SealSecret, i.ID, i.Secret)
	if err != nil {
		return 0, err
	}
	return i.ID, affected(s.pool.Exec(ctx, `
		UPDATE extension_instances SET tenant_id = $2, name = $3, site = $4, settings = $5,
			secret = COALESCE($6, secret), enabled = $7, collector = $8 WHERE id = $1`,
		i.ID, i.TenantID, i.Name, i.Site, settings, secret, i.Enabled, i.Collector))
}

func (s *Store) DeleteExtensionInstance(ctx context.Context, id int64) error {
	return affected(s.pool.Exec(ctx, `DELETE FROM extension_instances WHERE id = $1`, id))
}

// RecordExtensionRun stores the outcome of the latest collection.
func (s *Store) RecordExtensionRun(ctx context.Context, id int64, at time.Time, up bool, errMsg *string) error {
	_, err := s.pool.Exec(ctx, `UPDATE extension_instances SET last_run_at = $2, last_up = $3, last_error = $4 WHERE id = $1`, id, at, up, errMsg)
	return err
}
