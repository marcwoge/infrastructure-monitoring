// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"time"

	"ironwatch/internal/logproc"
)

// LogProcessingRule masks or extracts parts of log lines before agents send them.
type LogProcessingRule struct {
	ID        int64        `json:"id"`
	Name      string       `json:"name"`
	Spec      logproc.Spec `json:"spec"`
	Enabled   bool         `json:"enabled"`
	UpdatedAt time.Time    `json:"updatedAt"`
}

const logProcCols = `id, name, spec, enabled, updated_at`

func scanLogProc(r rowScanner) (LogProcessingRule, error) {
	var l LogProcessingRule
	err := r.Scan(&l.ID, &l.Name, &l.Spec, &l.Enabled, &l.UpdatedAt)
	return l, mapErr(err)
}

// ListLogProcessingRules returns all rules in creation order (the order in which agents apply them,
// masks before extractions).
func (s *Store) ListLogProcessingRules(ctx context.Context) ([]LogProcessingRule, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+logProcCols+` FROM log_processing_rules ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LogProcessingRule{}
	for rows.Next() {
		l, err := scanLogProc(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

func (s *Store) LogProcessingRule(ctx context.Context, id int64) (LogProcessingRule, error) {
	return scanLogProc(s.pool.QueryRow(ctx, `SELECT `+logProcCols+` FROM log_processing_rules WHERE id = $1`, id))
}

func (s *Store) CreateLogProcessingRule(ctx context.Context, l LogProcessingRule) (int64, error) {
	var id int64
	err := s.pool.QueryRow(ctx, `INSERT INTO log_processing_rules (name, spec, enabled) VALUES ($1, $2, $3) RETURNING id`,
		l.Name, l.Spec, l.Enabled).Scan(&id)
	return id, mapErr(err)
}

func (s *Store) UpdateLogProcessingRule(ctx context.Context, l LogProcessingRule) error {
	return affected(s.pool.Exec(ctx, `UPDATE log_processing_rules SET name = $2, spec = $3, enabled = $4, updated_at = now() WHERE id = $1`,
		l.ID, l.Name, l.Spec, l.Enabled))
}

func (s *Store) DeleteLogProcessingRule(ctx context.Context, id int64) error {
	return affected(s.pool.Exec(ctx, `DELETE FROM log_processing_rules WHERE id = $1`, id))
}

// LogMaskSalt returns the installation's salt for pseudonyms of masked values, creating it on first use.
func (s *Store) LogMaskSalt(ctx context.Context) (string, error) {
	var salt string
	if err := s.GetSetting(ctx, "log_mask_salt", &salt); err == nil && salt != "" {
		return salt, nil
	}
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	// concurrent first use: the first insert wins, everybody reads it back
	if _, err := s.pool.Exec(ctx, `INSERT INTO settings (key, value) VALUES ('log_mask_salt', to_jsonb($1::text)) ON CONFLICT (key) DO NOTHING`,
		hex.EncodeToString(b)); err != nil {
		return "", err
	}
	err := s.GetSetting(ctx, "log_mask_salt", &salt)
	return salt, err
}
