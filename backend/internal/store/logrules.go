// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package store

import (
	"context"
	"strconv"
	"time"

	"ironwatch/internal/logquery"
)

// LogRule raises an alert per system when a log search matches at least Threshold entries within WindowMinutes.
type LogRule struct {
	ID            int64           `json:"id"`
	Name          string          `json:"name"`
	Filter        logquery.Filter `json:"filter"`
	Threshold     int             `json:"threshold"`
	WindowMinutes int             `json:"windowMinutes"`
	Severity      string          `json:"severity"`
	Enabled       bool            `json:"enabled"`
	UpdatedAt     time.Time       `json:"updatedAt"`
}

// LogRuleKindPrefix prefixes the alert rule kind of log rules ("log.<id>").
const LogRuleKindPrefix = "log."

// Kind is the alert rule kind of the rule's alerts.
func (r LogRule) Kind() string { return LogRuleKindPrefix + strconv.FormatInt(r.ID, 10) }

const logRuleCols = `id, name, filter, threshold, window_minutes, severity, enabled, updated_at`

func scanLogRule(r rowScanner) (LogRule, error) {
	var l LogRule
	err := r.Scan(&l.ID, &l.Name, &l.Filter, &l.Threshold, &l.WindowMinutes, &l.Severity, &l.Enabled, &l.UpdatedAt)
	return l, mapErr(err)
}

func (s *Store) ListLogRules(ctx context.Context) ([]LogRule, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+logRuleCols+` FROM log_rules ORDER BY name, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LogRule{}
	for rows.Next() {
		l, err := scanLogRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

func (s *Store) LogRule(ctx context.Context, id int64) (LogRule, error) {
	return scanLogRule(s.pool.QueryRow(ctx, `SELECT `+logRuleCols+` FROM log_rules WHERE id = $1`, id))
}

func (s *Store) CreateLogRule(ctx context.Context, l LogRule) (int64, error) {
	var id int64
	err := s.pool.QueryRow(ctx, `INSERT INTO log_rules (name, filter, threshold, window_minutes, severity, enabled)
		VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
		l.Name, l.Filter, l.Threshold, l.WindowMinutes, l.Severity, l.Enabled).Scan(&id)
	return id, mapErr(err)
}

func (s *Store) UpdateLogRule(ctx context.Context, l LogRule) error {
	return affected(s.pool.Exec(ctx, `UPDATE log_rules SET name = $2, filter = $3, threshold = $4, window_minutes = $5,
		severity = $6, enabled = $7, updated_at = now() WHERE id = $1`,
		l.ID, l.Name, l.Filter, l.Threshold, l.WindowMinutes, l.Severity, l.Enabled))
}

// DeleteLogRule removes the rule and resolves its open alerts (without notification).
func (s *Store) DeleteLogRule(ctx context.Context, id int64) error {
	if err := affected(s.pool.Exec(ctx, `DELETE FROM log_rules WHERE id = $1`, id)); err != nil {
		return err
	}
	_, err := s.pool.Exec(ctx, `UPDATE alerts SET status = 'resolved', resolved_at = now() WHERE status <> 'resolved' AND rule_kind = $1`,
		LogRuleKindPrefix+strconv.FormatInt(id, 10))
	return err
}
