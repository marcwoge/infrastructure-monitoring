// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package store

import (
	"context"
	"strings"
	"time"
)

// Sessions are stored by the SHA-256 of the cookie token, never the token itself.

func (s *Store) CreateSession(ctx context.Context, tokenHash []byte, userID int64, expires time.Time, userAgent, ip string) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO sessions (token_hash, user_id, expires_at, user_agent, ip) VALUES ($1, $2, $3, $4, $5)`,
		tokenHash, userID, expires, userAgent, ip)
	return mapErr(err)
}

// SessionUser returns the user of a valid session and extends it by idle
// (sliding expiry), but never beyond maxAge after login.
func (s *Store) SessionUser(ctx context.Context, tokenHash []byte, idle, maxAge time.Duration) (User, error) {
	row := s.pool.QueryRow(ctx, `
		WITH sess AS (
			UPDATE sessions SET last_seen_at = now(), expires_at = GREATEST(expires_at, now() + make_interval(secs => $2))
			WHERE token_hash = $1 AND NOT pending AND expires_at > now() AND created_at > now() - make_interval(secs => $3)
			RETURNING user_id
		)
		SELECT `+prefixed("u.", userCols)+` FROM users u JOIN sess ON sess.user_id = u.id WHERE NOT u.disabled`,
		tokenHash, idle.Seconds(), maxAge.Seconds())
	return scanUser(row)
}

// CreatePendingSession stores a session that only allows the second login step.
func (s *Store) CreatePendingSession(ctx context.Context, tokenHash []byte, userID int64, expires time.Time, userAgent, ip string) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO sessions (token_hash, user_id, expires_at, user_agent, ip, pending) VALUES ($1, $2, $3, $4, $5, true)`,
		tokenHash, userID, expires, userAgent, ip)
	return mapErr(err)
}

// PendingSessionUser returns the user of a valid pending session.
func (s *Store) PendingSessionUser(ctx context.Context, tokenHash []byte) (User, error) {
	return scanUser(s.pool.QueryRow(ctx, `
		SELECT `+prefixed("u.", userCols)+` FROM users u JOIN sessions se ON se.user_id = u.id
		WHERE se.token_hash = $1 AND se.pending AND se.expires_at > now() AND NOT u.disabled`, tokenHash))
}

func (s *Store) DeleteSession(ctx context.Context, tokenHash []byte) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM sessions WHERE token_hash = $1`, tokenHash)
	return err
}

// DeleteUserSessions logs a user out everywhere, optionally keeping one session.
func (s *Store) DeleteUserSessions(ctx context.Context, userID int64, keep []byte) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM sessions WHERE user_id = $1 AND ($2::bytea IS NULL OR token_hash <> $2)`, userID, keep)
	return err
}

func (s *Store) PurgeExpiredSessions(ctx context.Context) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM sessions WHERE expires_at <= now()`)
	return tag.RowsAffected(), err
}

func prefixed(p, cols string) string {
	parts := strings.Split(cols, ",")
	for i, c := range parts {
		parts[i] = p + strings.TrimSpace(c)
	}
	return strings.Join(parts, ", ")
}
