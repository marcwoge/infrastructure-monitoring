// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package store

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"ironwatch/internal/vault"
)

// Tables whose rows hold secrets sealed by the vault. The table name and row ID are
// the associated data of the ciphertext (vault.RowAAD), so a value copied into another
// row no longer decrypts.
const (
	TableChannels   = "notification_channels"
	TableProfiles   = "agent_profiles"
	TableDevices    = "devices"
	TableExtensions = "extension_instances"
	TableUsers      = "users"
	TableDiscovery  = "discovery_sites"
	TableGreenbone  = "greenbone_connections"
)

// sealedColumns lists every column holding vault ciphertexts (for the key rotation).
var sealedColumns = []struct{ table, column string }{
	{TableChannels, "secret"},
	{TableProfiles, "secret"},
	{TableDevices, "secret"},
	{TableExtensions, "secret"},
	{TableDiscovery, "secret"},
	{TableGreenbone, "secret"},
	{TableUsers, "totp_secret"},
	{TableUsers, "totp_pending"},
}

// SealedSettings maps settings keys to the JSON field holding a sealed value
// (bytes, base64 in JSON); the associated data is vault.SettingAAD(key).
var SealedSettings = map[string]string{
	"ldap": "passwordSealed",
	"oidc": "secretSealed",
}

// SealFunc seals the secret of a record once its ID is known (new records get their
// ID before the insert). A nil result keeps the stored secret on update.
type SealFunc func(id int64) ([]byte, error)

func sealWith(f SealFunc, id int64, fallback []byte) ([]byte, error) {
	if f == nil {
		return fallback, nil
	}
	return f(id)
}

// newID reserves the next ID of a table with a BIGSERIAL id column.
func (s *Store) newID(ctx context.Context, table string) (int64, error) {
	var id int64
	err := s.pool.QueryRow(ctx, `SELECT nextval(pg_get_serial_sequence($1, 'id'))`, table).Scan(&id)
	return id, err
}

// RewrapFunc re-encrypts one sealed value for the given associated data.
type RewrapFunc func(aad string, data []byte) ([]byte, error)

// RewrapSecrets re-encrypts every sealed value in one transaction (key rotation and
// upgrade of legacy values without associated data). It returns the number of values.
// Any error rolls everything back, so the database never mixes two keys.
func (s *Store) RewrapSecrets(ctx context.Context, rewrap RewrapFunc) (int, error) {
	n := 0
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		n = 0
		for _, c := range sealedColumns {
			rows, err := tx.Query(ctx, fmt.Sprintf(`SELECT id, %s FROM %s WHERE %s IS NOT NULL ORDER BY id FOR UPDATE`, c.column, c.table, c.column))
			if err != nil {
				return err
			}
			type item struct {
				id   int64
				data []byte
			}
			var items []item
			for rows.Next() {
				var it item
				if err := rows.Scan(&it.id, &it.data); err != nil {
					rows.Close()
					return err
				}
				items = append(items, it)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
			for _, it := range items {
				out, err := rewrap(vault.RowAAD(c.table, it.id), it.data)
				if err != nil {
					return fmt.Errorf("%s.%s id %d: %w", c.table, c.column, it.id, err)
				}
				if _, err := tx.Exec(ctx, fmt.Sprintf(`UPDATE %s SET %s = $2 WHERE id = $1`, c.table, c.column), it.id, out); err != nil {
					return err
				}
				n++
			}
		}
		for key, field := range SealedSettings {
			var raw []byte
			err := tx.QueryRow(ctx, `SELECT value FROM settings WHERE key = $1 FOR UPDATE`, key).Scan(&raw)
			if errors.Is(err, pgx.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			var m map[string]json.RawMessage
			if err := json.Unmarshal(raw, &m); err != nil {
				return fmt.Errorf("settings %s: %w", key, err)
			}
			var data []byte
			if v, ok := m[field]; !ok || json.Unmarshal(v, &data) != nil || len(data) == 0 {
				continue
			}
			out, err := rewrap(vault.SettingAAD(key), data)
			if err != nil {
				return fmt.Errorf("settings %s: %w", key, err)
			}
			m[field], _ = json.Marshal(base64.StdEncoding.EncodeToString(out))
			raw, _ = json.Marshal(m)
			if _, err := tx.Exec(ctx, `UPDATE settings SET value = $2, updated_at = now() WHERE key = $1`, key, raw); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	return n, err
}

// WebhookRewrite converts one webhook channel whose URL is still stored in plain text
// in its config: it returns the new config and the new sealed secret.
type WebhookRewrite func(id int64, config json.RawMessage, secret []byte) (json.RawMessage, []byte, error)

// MigrateWebhookURLs rewrites all webhook channels whose config still contains the URL
// (stored by versions up to 0.1.20). Several cores starting at once are serialized; the
// rewrite is idempotent. It returns the number of migrated channels; channels whose
// rewrite failed are left unchanged and reported in the error.
func (s *Store) MigrateWebhookURLs(ctx context.Context, rewrite WebhookRewrite) (int, error) {
	n := 0
	var skipped []error
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		n, skipped = 0, nil
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(4243)`); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id, config, secret FROM notification_channels
			WHERE type = 'webhook' AND COALESCE(config->>'url', '') <> '' ORDER BY id FOR UPDATE`)
		if err != nil {
			return err
		}
		type item struct {
			id     int64
			config json.RawMessage
			secret []byte
		}
		var items []item
		for rows.Next() {
			var it item
			if err := rows.Scan(&it.id, &it.config, &it.secret); err != nil {
				rows.Close()
				return err
			}
			items = append(items, it)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, it := range items {
			cfg, sec, err := rewrite(it.id, it.config, it.secret)
			if err != nil {
				// keep this channel as it is (it still works, the URL stays unmasked in the
				// database) and convert the others; the caller logs the error
				skipped = append(skipped, fmt.Errorf("webhook channel %d: %w", it.id, err))
				continue
			}
			if _, err := tx.Exec(ctx, `UPDATE notification_channels SET config = $2, secret = $3, updated_at = now() WHERE id = $1`,
				it.id, cfg, sec); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return n, errors.Join(skipped...)
}
