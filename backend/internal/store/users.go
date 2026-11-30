// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package store

import (
	"context"
	"time"
)

type Role string

const (
	RoleAdmin    Role = "admin"
	RoleOperator Role = "operator"
	RoleViewer   Role = "viewer"
	// RoleCustomer is the read-only role of customer staff: only the portal of their own tenants, which they must
	// be restricted to (a customer without tenants sees nothing).
	RoleCustomer Role = "customer"
)

func (r Role) Valid() bool {
	return r == RoleAdmin || r == RoleOperator || r == RoleViewer || r == RoleCustomer
}

type User struct {
	ID                 int64      `json:"id"`
	Username           string     `json:"username"`
	DisplayName        string     `json:"displayName"`
	PasswordHash       string     `json:"-"`
	Role               Role       `json:"role"`
	MustChangePassword bool       `json:"mustChangePassword"`
	Disabled           bool       `json:"disabled"`
	Locale             *string    `json:"locale"`
	Tenants            []string   `json:"tenants"` // nil = all tenants
	CreatedAt          time.Time  `json:"createdAt"`
	LastLoginAt        *time.Time `json:"lastLoginAt"`
	TOTPEnabledAt      *time.Time `json:"totpEnabledAt"`
	TOTPEnabled        bool       `json:"totpEnabled"`
	// Source is "local" or "oidc" (created by single sign-on, no local password).
	Source string `json:"source"`
	// MFASetupRequired is set by the server when the 2FA policy applies but TOTP is not set up yet.
	MFASetupRequired bool `json:"mfaSetupRequired"`
}

const userCols = `id, username, display_name, password_hash, role, must_change_password, disabled, locale, tenants, created_at, last_login_at, totp_enabled_at, source`

type rowScanner interface{ Scan(dest ...any) error }

func scanUser(r rowScanner) (User, error) {
	var u User
	err := r.Scan(&u.ID, &u.Username, &u.DisplayName, &u.PasswordHash, &u.Role, &u.MustChangePassword,
		&u.Disabled, &u.Locale, &u.Tenants, &u.CreatedAt, &u.LastLoginAt, &u.TOTPEnabledAt, &u.Source)
	u.TOTPEnabled = u.TOTPEnabledAt != nil
	return u, mapErr(err)
}

func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `SELECT count(*) FROM users`).Scan(&n)
	return n, err
}

// CountActiveAdmins is used to prevent locking everybody out.
func (s *Store) CountActiveAdmins(ctx context.Context) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `SELECT count(*) FROM users WHERE role = 'admin' AND NOT disabled`).Scan(&n)
	return n, err
}

type NewUser struct {
	Username           string
	DisplayName        string
	PasswordHash       string
	Role               Role
	MustChangePassword bool
}

func (s *Store) CreateUser(ctx context.Context, n NewUser) (User, error) {
	return scanUser(s.pool.QueryRow(ctx, `
		INSERT INTO users (username, display_name, password_hash, role, must_change_password)
		VALUES ($1, $2, $3, $4, $5) RETURNING `+userCols,
		n.Username, n.DisplayName, n.PasswordHash, n.Role, n.MustChangePassword))
}

func (s *Store) UserByUsername(ctx context.Context, username string) (User, error) {
	return scanUser(s.pool.QueryRow(ctx, `SELECT `+userCols+` FROM users WHERE username = $1`, username))
}

func (s *Store) UserByID(ctx context.Context, id int64) (User, error) {
	return scanUser(s.pool.QueryRow(ctx, `SELECT `+userCols+` FROM users WHERE id = $1`, id))
}

func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+userCols+` FROM users ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	users := []User{}
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		users = append(users, u)
	}
	return users, rows.Err()
}

type UserPatch struct {
	DisplayName *string
	Role        *Role
	Disabled    *bool
	Locale      *string
	// SetTenants applies Tenants (nil = all tenants).
	SetTenants bool
	Tenants    []string
}

func (s *Store) UpdateUser(ctx context.Context, id int64, p UserPatch) (User, error) {
	return scanUser(s.pool.QueryRow(ctx, `
		UPDATE users SET
			display_name = COALESCE($2, display_name),
			role         = COALESCE($3, role),
			disabled     = COALESCE($4, disabled),
			locale       = COALESCE($5, locale),
			tenants      = CASE WHEN $6 THEN $7::text[] ELSE tenants END,
			updated_at   = now()
		WHERE id = $1 RETURNING `+userCols,
		id, p.DisplayName, p.Role, p.Disabled, p.Locale, p.SetTenants, p.Tenants))
}

func (s *Store) SetPassword(ctx context.Context, id int64, hash string, mustChange bool) error {
	return affected(s.pool.Exec(ctx, `
		UPDATE users SET password_hash = $2, must_change_password = $3, updated_at = now() WHERE id = $1`,
		id, hash, mustChange))
}

func (s *Store) TouchLogin(ctx context.Context, id int64) error {
	return affected(s.pool.Exec(ctx, `UPDATE users SET last_login_at = now() WHERE id = $1`, id))
}

// User sources other than local accounts (no usable local password).
const (
	SourceLocal = "local"
	SourceOIDC  = "oidc" // single sign-on
	SourceLDAP  = "ldap" // directory (LDAP / Active Directory)
)

// ExternalUser is a user as described by the identity provider at sign-in.
type ExternalUser struct {
	Source      string // SourceOIDC or SourceLDAP
	ExternalID  string
	Username    string
	DisplayName string
	Role        Role
	Tenants     []string // nil = all tenants
}

// UserByExternalID finds a single sign-on user.
func (s *Store) UserByExternalID(ctx context.Context, externalID string) (User, error) {
	return scanUser(s.pool.QueryRow(ctx, `SELECT `+userCols+` FROM users WHERE external_id = $1`, externalID))
}

// UpsertExternalUser creates a single sign-on user or updates name, role and tenants
// from the identity provider. Such users have no usable local password.
// ErrConflict if the user name belongs to another account.
func (s *Store) UpsertExternalUser(ctx context.Context, e ExternalUser) (User, error) {
	return scanUser(s.pool.QueryRow(ctx, `
		INSERT INTO users (username, display_name, password_hash, role, tenants, source, external_id)
		VALUES ($1, $2, '!', $3, $4, $6, $5)
		ON CONFLICT (external_id) DO UPDATE SET
			display_name = EXCLUDED.display_name, role = EXCLUDED.role, tenants = EXCLUDED.tenants, updated_at = now()
		RETURNING `+userCols,
		e.Username, e.DisplayName, e.Role, e.Tenants, e.ExternalID, e.Source))
}

func (s *Store) DeleteUser(ctx context.Context, id int64) error {
	return affected(s.pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, id))
}
