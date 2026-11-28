// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package store

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// TOTP secrets are passed in and out sealed by the vault; the store never sees them in clear.

// TOTPData is the stored two-factor state of a user.
type TOTPData struct {
	Secret  []byte // sealed, nil = not enabled
	Pending []byte // sealed secret being set up
}

func (s *Store) TOTP(ctx context.Context, userID int64) (TOTPData, error) {
	var d TOTPData
	err := s.pool.QueryRow(ctx, `SELECT totp_secret, totp_pending FROM users WHERE id = $1`, userID).Scan(&d.Secret, &d.Pending)
	return d, mapErr(err)
}

// StartTOTPSetup stores a new secret that becomes active once confirmed with EnableTOTP.
func (s *Store) StartTOTPSetup(ctx context.Context, userID int64, sealed []byte) error {
	return affected(s.pool.Exec(ctx, `UPDATE users SET totp_pending = $2, updated_at = now() WHERE id = $1`, userID, sealed))
}

// EnableTOTP activates the pending secret (step = the time step of the confirming
// code) and replaces the recovery codes. ErrNotFound if nothing is pending.
func (s *Store) EnableTOTP(ctx context.Context, userID int64, pending []byte, step int64, codeHashes [][]byte) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := affected(tx.Exec(ctx, `
			UPDATE users SET totp_secret = totp_pending, totp_pending = NULL, totp_enabled_at = now(),
				totp_last_step = $3, updated_at = now()
			WHERE id = $1 AND totp_pending = $2`, userID, pending, step)); err != nil {
			return err
		}
		return replaceRecoveryCodes(ctx, tx, userID, codeHashes)
	})
}

// DisableTOTP removes two-factor authentication (also used by the admin reset).
func (s *Store) DisableTOTP(ctx context.Context, userID int64) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := affected(tx.Exec(ctx, `
			UPDATE users SET totp_secret = NULL, totp_pending = NULL, totp_enabled_at = NULL, totp_last_step = NULL,
				updated_at = now()
			WHERE id = $1`, userID)); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM user_recovery_codes WHERE user_id = $1`, userID)
		return err
	})
}

// UseTOTPStep records an accepted time step; false if this or a later step was already used.
func (s *Store) UseTOTPStep(ctx context.Context, userID, step int64) (bool, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE users SET totp_last_step = $2
		WHERE id = $1 AND totp_secret IS NOT NULL AND (totp_last_step IS NULL OR totp_last_step < $2)`, userID, step)
	return tag.RowsAffected() == 1, err
}

// UseRecoveryCode marks an unused recovery code as used; false if unknown or used.
func (s *Store) UseRecoveryCode(ctx context.Context, userID int64, hash []byte) (bool, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE user_recovery_codes SET used_at = now()
		WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL`, userID, hash)
	return tag.RowsAffected() == 1, err
}

func (s *Store) ReplaceRecoveryCodes(ctx context.Context, userID int64, codeHashes [][]byte) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error { return replaceRecoveryCodes(ctx, tx, userID, codeHashes) })
}

func replaceRecoveryCodes(ctx context.Context, tx pgx.Tx, userID int64, codeHashes [][]byte) error {
	if _, err := tx.Exec(ctx, `DELETE FROM user_recovery_codes WHERE user_id = $1`, userID); err != nil {
		return err
	}
	for _, h := range codeHashes {
		if _, err := tx.Exec(ctx, `INSERT INTO user_recovery_codes (user_id, code_hash) VALUES ($1, $2)`, userID, h); err != nil {
			return err
		}
	}
	return nil
}

// RecoveryCodesLeft counts the unused recovery codes.
func (s *Store) RecoveryCodesLeft(ctx context.Context, userID int64) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `SELECT count(*) FROM user_recovery_codes WHERE user_id = $1 AND used_at IS NULL`, userID).Scan(&n)
	return n, err
}
