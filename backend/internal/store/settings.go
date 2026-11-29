// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

// GetSetting decodes the setting key into v. It returns ErrNotFound if unset.
func (s *Store) GetSetting(ctx context.Context, key string, v any) error {
	var raw []byte
	if err := s.pool.QueryRow(ctx, `SELECT value FROM settings WHERE key = $1`, key).Scan(&raw); err != nil {
		return mapErr(err)
	}
	return json.Unmarshal(raw, v)
}

func (s *Store) PutSetting(ctx context.Context, key string, v any, userID *int64) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `
		INSERT INTO settings (key, value, updated_by) VALUES ($1, $2, $3)
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_by = EXCLUDED.updated_by, updated_at = now()`,
		key, raw, userID)
	return err
}

// RaiseSettingCounter raises the number field of the JSON object stored under key to v if v is higher, atomically
// across instances (row lock). It returns the value before (0 if unset).
func (s *Store) RaiseSettingCounter(ctx context.Context, key, field string, v int64) (int64, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO settings (key, value) VALUES ($1, '{}') ON CONFLICT (key) DO NOTHING`, key); err != nil {
		return 0, err
	}
	var prev int64
	if err := tx.QueryRow(ctx, `SELECT COALESCE((value->>$2)::bigint, 0) FROM settings WHERE key = $1 FOR UPDATE`, key, field).Scan(&prev); err != nil {
		return 0, err
	}
	if v > prev {
		if _, err := tx.Exec(ctx, `UPDATE settings SET value = jsonb_set(value, ARRAY[$2::text], to_jsonb($3::bigint)), updated_at = now()
			WHERE key = $1`, key, field, v); err != nil {
			return 0, err
		}
	}
	return prev, tx.Commit(ctx)
}

type Asset struct {
	ContentType string
	Data        []byte
	UpdatedAt   time.Time
}

func (s *Store) GetAsset(ctx context.Context, name string) (Asset, error) {
	var a Asset
	err := s.pool.QueryRow(ctx, `SELECT content_type, data, updated_at FROM assets WHERE name = $1`, name).
		Scan(&a.ContentType, &a.Data, &a.UpdatedAt)
	return a, mapErr(err)
}

func (s *Store) PutAsset(ctx context.Context, name, contentType string, data []byte) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO assets (name, content_type, data) VALUES ($1, $2, $3)
		ON CONFLICT (name) DO UPDATE SET content_type = EXCLUDED.content_type, data = EXCLUDED.data, updated_at = now()`,
		name, contentType, data)
	return err
}

func (s *Store) DeleteAsset(ctx context.Context, name string) error {
	err := affected(s.pool.Exec(ctx, `DELETE FROM assets WHERE name = $1`, name))
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}

// AssetNames lists stored assets with their update time (used to build cache-busting URLs).
func (s *Store) AssetNames(ctx context.Context) (map[string]time.Time, error) {
	rows, err := s.pool.Query(ctx, `SELECT name, updated_at FROM assets`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]time.Time{}
	for rows.Next() {
		var n string
		var t time.Time
		if err := rows.Scan(&n, &t); err != nil {
			return nil, err
		}
		out[n] = t
	}
	return out, rows.Err()
}

type AuditEntry struct {
	ID      int64          `json:"id"`
	At      time.Time      `json:"at"`
	Actor   string         `json:"actor"`
	Action  string         `json:"action"`
	Target  string         `json:"target"`
	Details map[string]any `json:"details"`
	IP      string         `json:"ip"`
}

// Audit writes an entry to the audit log. URLs in target and details lose user info,
// query string and fragment (RedactURL): they may carry credentials or tokens.
func (s *Store) Audit(ctx context.Context, userID *int64, actor, action, target string, details map[string]any, ip string) error {
	if details == nil {
		details = map[string]any{}
	}
	target = RedactURL(target)
	raw, err := json.Marshal(redactValue(details))
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO audit_log (user_id, actor, action, target, details, ip) VALUES ($1, $2, $3, $4, $5, $6)`,
		userID, actor, action, target, raw, ip)
	return err
}

func (s *Store) ListAudit(ctx context.Context, limit int) ([]AuditEntry, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, at, actor, action, target, details, ip FROM audit_log ORDER BY at DESC, id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEntry{}
	for rows.Next() {
		var e AuditEntry
		var raw []byte
		if err := rows.Scan(&e.ID, &e.At, &e.Actor, &e.Action, &e.Target, &raw, &e.IP); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &e.Details); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
