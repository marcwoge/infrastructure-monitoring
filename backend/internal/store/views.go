// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package store

import (
	"context"
	"encoding/json"
	"time"
)

// AlertBucket is the number of alerts of one severity that started firing in one time bucket.
type AlertBucket struct {
	Bucket   time.Time
	Severity string
	Count    int
}

// AlertHistory counts fired alerts per bucket since start. tenants nil = all tenants.
func (s *Store) AlertHistory(ctx context.Context, start time.Time, step time.Duration, tenants []string) ([]AlertBucket, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT date_bin($2::interval, firing_at, $1), severity, count(*)
		FROM alerts
		WHERE firing_at >= $1 AND ($3::text[] IS NULL OR tenant = ANY($3))
		GROUP BY 1, 2 ORDER BY 1`, start, step, tenants)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AlertBucket{}
	for rows.Next() {
		var b AlertBucket
		if err := rows.Scan(&b.Bucket, &b.Severity, &b.Count); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// ---------- saved log searches ----------

type SavedSearch struct {
	ID        int64           `json:"id"`
	Name      string          `json:"name"`
	Params    json.RawMessage `json:"params"`
	CreatedAt time.Time       `json:"createdAt"`
}

func (s *Store) ListSavedSearches(ctx context.Context, userID int64) ([]SavedSearch, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, name, params, created_at FROM saved_searches WHERE user_id = $1 ORDER BY name`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SavedSearch{}
	for rows.Next() {
		var ss SavedSearch
		if err := rows.Scan(&ss.ID, &ss.Name, &ss.Params, &ss.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, ss)
	}
	return out, rows.Err()
}

// SaveSearch stores a search under a name; an existing search with that name is replaced.
func (s *Store) SaveSearch(ctx context.Context, userID int64, name string, params json.RawMessage) (SavedSearch, error) {
	ss := SavedSearch{Name: name, Params: params}
	err := s.pool.QueryRow(ctx, `
		INSERT INTO saved_searches (user_id, name, params) VALUES ($1, $2, $3)
		ON CONFLICT (user_id, name) DO UPDATE SET params = EXCLUDED.params
		RETURNING id, created_at`, userID, name, params).Scan(&ss.ID, &ss.CreatedAt)
	return ss, mapErr(err)
}

func (s *Store) DeleteSavedSearch(ctx context.Context, userID, id int64) error {
	return affected(s.pool.Exec(ctx, `DELETE FROM saved_searches WHERE id = $1 AND user_id = $2`, id, userID))
}
