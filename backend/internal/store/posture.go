// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
)

// ScoreSnapshot is the security score of a tenant (Host "") or one of its systems on one day.
type ScoreSnapshot struct {
	Tenant     string             `json:"tenant"`
	Host       string             `json:"host,omitempty"`
	Day        time.Time          `json:"-"`
	Date       string             `json:"day"` // YYYY-MM-DD
	Score      int                `json:"score"`
	Systems    int                `json:"systems,omitempty"`
	Deductions map[string]float64 `json:"deductions"`
}

// SaveScoreSnapshots stores (or replaces) the snapshots of one day in one transaction.
func (s *Store) SaveScoreSnapshots(ctx context.Context, day time.Time, snaps []ScoreSnapshot) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	d := day.UTC().Format(time.DateOnly)
	for _, sn := range snaps {
		ded := sn.Deductions
		if ded == nil {
			ded = map[string]float64{}
		}
		b, err := json.Marshal(ded)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO security_score_snapshots (tenant, host, day, score, systems, deductions) VALUES ($1, $2, $3::date, $4, $5, $6)
			ON CONFLICT (tenant, host, day) DO UPDATE SET score = $4, systems = $5, deductions = $6`,
			sn.Tenant, sn.Host, d, sn.Score, sn.Systems, b); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// HasScoreSnapshots reports whether snapshots of the day exist.
func (s *Store) HasScoreSnapshots(ctx context.Context, day time.Time) (bool, error) {
	var ok bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM security_score_snapshots WHERE day = $1::date)`,
		day.UTC().Format(time.DateOnly)).Scan(&ok)
	return ok, err
}

// ScoreHistory returns the snapshots of a tenant (host "") or one of its systems since a day, oldest first.
func (s *Store) ScoreHistory(ctx context.Context, tenant, host string, since time.Time) ([]ScoreSnapshot, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT tenant, host, day, score, systems, deductions FROM security_score_snapshots
		WHERE tenant = $1 AND lower(host) = lower($2) AND day >= $3::date ORDER BY day`,
		tenant, host, since.UTC().Format(time.DateOnly))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (ScoreSnapshot, error) {
		var sn ScoreSnapshot
		var b []byte
		if err := r.Scan(&sn.Tenant, &sn.Host, &sn.Day, &sn.Score, &sn.Systems, &b); err != nil {
			return sn, err
		}
		sn.Date = sn.Day.Format(time.DateOnly)
		return sn, json.Unmarshal(b, &sn.Deductions)
	})
}

// PurgeScoreSnapshots deletes snapshots older than the given day.
func (s *Store) PurgeScoreSnapshots(ctx context.Context, before time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM security_score_snapshots WHERE day < $1::date`, before.UTC().Format(time.DateOnly))
	return tag.RowsAffected(), err
}
