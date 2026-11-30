// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"ironwatch/internal/auth"
	"ironwatch/internal/secrets"
	"ironwatch/internal/store"
)

var usernamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._@-]{1,99}$`)

func pathID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		apiError(w, http.StatusNotFound, "not_found", "")
		return 0, false
	}
	return id, true
}

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.opt.Store.ListUsers(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

// tempPassword creates a one-time password the user must change at first login.
func tempPassword() (plain, hash string, err error) {
	plain, err = secrets.GeneratePassword(16)
	if err != nil {
		return "", "", err
	}
	hash, err = auth.HashPassword(plain)
	return plain, hash, err
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username    string          `json:"username"`
		DisplayName string          `json:"displayName"`
		Role        store.Role      `json:"role"`
		Tenants     json.RawMessage `json:"tenants"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	req.Username = auth.NormalizeUsername(req.Username)
	req.DisplayName = strings.TrimSpace(req.DisplayName)
	switch {
	case !usernamePattern.MatchString(req.Username):
		fieldError(w, "username", "2-100 characters: a-z, 0-9, . _ - @")
		return
	case utf8.RuneCountInString(req.DisplayName) > 100:
		fieldError(w, "displayName", "max 100 characters")
		return
	case !req.Role.Valid():
		fieldError(w, "role", "invalid role")
		return
	}
	var tenants []string
	if len(req.Tenants) > 0 {
		var ok bool
		if tenants, ok = s.validTenantList(w, r, req.Tenants); !ok {
			return
		}
	}
	if req.Role == store.RoleCustomer && len(tenants) == 0 {
		fieldError(w, "tenants", "customers need at least one tenant")
		return
	}
	plain, hash, err := tempPassword()
	if err != nil {
		s.internalError(w, err)
		return
	}
	user, err := s.opt.Store.CreateUser(r.Context(), store.NewUser{
		Username: req.Username, DisplayName: req.DisplayName, PasswordHash: hash, Role: req.Role, MustChangePassword: true,
	})
	if errors.Is(err, store.ErrConflict) {
		fieldError(w, "username", "already exists")
		return
	}
	if err == nil && tenants != nil {
		user, err = s.opt.Store.UpdateUser(r.Context(), user.ID, store.UserPatch{SetTenants: true, Tenants: tenants})
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "user.created", user.Username, map[string]any{"role": user.Role, "tenants": user.Tenants})
	writeJSON(w, http.StatusCreated, map[string]any{"user": user, "temporaryPassword": plain})
}

// guardAdmins prevents removing the last active administrator.
func (s *Server) guardAdmins(w http.ResponseWriter, r *http.Request, target store.User) bool {
	if target.Role != store.RoleAdmin || target.Disabled {
		return true
	}
	n, err := s.opt.Store.CountActiveAdmins(r.Context())
	if err != nil {
		s.internalError(w, err)
		return false
	}
	if n <= 1 {
		apiError(w, http.StatusConflict, "last_admin", "")
		return false
	}
	return true
}

func (s *Server) updateUser(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req struct {
		DisplayName *string         `json:"displayName"`
		Role        *store.Role     `json:"role"`
		Disabled    *bool           `json:"disabled"`
		Tenants     json.RawMessage `json:"tenants"` // absent = unchanged, null = all, [...] = restricted
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	target, err := s.opt.Store.UserByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	me := currentUser(r)
	if req.Role != nil && !req.Role.Valid() {
		fieldError(w, "role", "invalid role")
		return
	}
	if req.DisplayName != nil {
		trimmed := strings.TrimSpace(*req.DisplayName)
		if utf8.RuneCountInString(trimmed) > 100 {
			fieldError(w, "displayName", "max 100 characters")
			return
		}
		req.DisplayName = &trimmed
	}
	demotes := req.Role != nil && *req.Role != store.RoleAdmin
	disables := req.Disabled != nil && *req.Disabled
	if target.ID == me.ID && (demotes || disables) {
		apiError(w, http.StatusConflict, "self_lockout", "")
		return
	}
	if (demotes || disables) && !s.guardAdmins(w, r, target) {
		return
	}

	patch := store.UserPatch{DisplayName: req.DisplayName, Role: req.Role, Disabled: req.Disabled}
	if len(req.Tenants) > 0 {
		tenants, ok := s.validTenantList(w, r, req.Tenants)
		if !ok {
			return
		}
		patch.SetTenants, patch.Tenants = true, tenants
	}
	// customers must stay restricted to tenants (role and tenants as they will be after the change)
	role, tenants := target.Role, target.Tenants
	if req.Role != nil {
		role = *req.Role
	}
	if patch.SetTenants {
		tenants = patch.Tenants
	}
	if role == store.RoleCustomer && len(tenants) == 0 {
		fieldError(w, "tenants", "customers need at least one tenant")
		return
	}
	user, err := s.opt.Store.UpdateUser(r.Context(), id, patch)
	if err != nil {
		s.internalError(w, err)
		return
	}
	if disables {
		_ = s.opt.Store.DeleteUserSessions(r.Context(), id, nil)
	}
	s.audit(r, "user.updated", user.Username, map[string]any{"role": user.Role, "disabled": user.Disabled, "tenants": user.Tenants})
	writeJSON(w, http.StatusOK, user)
}

func (s *Server) resetPassword(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	target, err := s.opt.Store.UserByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	if target.Source != store.SourceLocal {
		// would turn a single sign-on / directory account into a local one
		apiError(w, http.StatusConflict, "external_account", "")
		return
	}
	plain, hash, err := tempPassword()
	if err != nil {
		s.internalError(w, err)
		return
	}
	if err := s.opt.Store.SetPassword(r.Context(), id, hash, true); err != nil {
		s.internalError(w, err)
		return
	}
	_ = s.opt.Store.DeleteUserSessions(r.Context(), id, nil)
	s.audit(r, "user.password_reset", target.Username, nil)
	writeJSON(w, http.StatusOK, map[string]any{"temporaryPassword": plain})
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if id == currentUser(r).ID {
		apiError(w, http.StatusConflict, "self_lockout", "")
		return
	}
	target, err := s.opt.Store.UserByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	if !s.guardAdmins(w, r, target) {
		return
	}
	if err := s.opt.Store.DeleteUser(r.Context(), id); err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "user.deleted", target.Username, nil)
	w.WriteHeader(http.StatusNoContent)
}

// validTenantList parses a tenant restriction: null = all tenants, otherwise known tenant slugs.
func (s *Server) validTenantList(w http.ResponseWriter, r *http.Request, raw json.RawMessage) ([]string, bool) {
	if string(raw) == "null" {
		return nil, true
	}
	var slugs []string
	if err := json.Unmarshal(raw, &slugs); err != nil {
		fieldError(w, "tenants", "list of tenant short names or null")
		return nil, false
	}
	tenants, err := s.opt.Store.ListTenants(r.Context())
	if err != nil {
		s.internalError(w, err)
		return nil, false
	}
	known := map[string]bool{}
	for _, t := range tenants {
		known[t.Slug] = true
	}
	out := []string{}
	for _, sl := range slugs {
		if !known[sl] {
			fieldError(w, "tenants", "unknown tenant: "+sl)
			return nil, false
		}
		out = append(out, sl)
	}
	return out, true
}
