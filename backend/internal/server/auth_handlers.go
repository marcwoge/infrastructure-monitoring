// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"ironwatch/internal/auth"
	"ironwatch/internal/publicurl"
	"ironwatch/internal/store"
)

// EnsureAdmin creates the initial admin account while no user exists.
// The password must be changed on first login.
func EnsureAdmin(ctx context.Context, st *store.Store, username, password string) (created bool, err error) {
	n, err := st.CountUsers(ctx)
	if err != nil || n > 0 {
		return false, err
	}
	if password == "" {
		return false, fmt.Errorf("no user exists yet: set IRONWATCH_ADMIN_PASSWORD for the initial admin account")
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		return false, fmt.Errorf("IRONWATCH_ADMIN_PASSWORD: %w (minimum %d characters)", err, auth.MinPasswordLength)
	}
	_, err = st.CreateUser(ctx, store.NewUser{
		Username: username, DisplayName: "Administrator", PasswordHash: hash,
		Role: store.RoleAdmin, MustChangePassword: true,
	})
	if errors.Is(err, store.ErrConflict) {
		return false, nil // created concurrently by another instance
	}
	return err == nil, err
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	username := auth.NormalizeUsername(req.Username)
	// per client and user name, plus a higher limit per user name alone against guessing from many addresses
	key, account := clientIP(r)+"|"+username, "login|"+username
	// the client address came from X-Forwarded-For: also limit per proxy, which a forged header cannot rotate
	peer := ""
	if p := peerIP(r); p != clientIP(r) {
		peer = "peer|" + p
	}
	if !s.throttle.Allowed(key) || !s.accounts.Allowed(account) {
		apiError(w, http.StatusTooManyRequests, "too_many_attempts", "")
		return
	}
	if peer != "" && !s.peers.Allowed(peer) {
		if now := time.Now().Unix(); now-s.peerWarned.Load() > 900 {
			s.peerWarned.Store(now)
			s.log.Warn("many failed logins through one reverse proxy, logins via it are paused for up to 15 minutes; "+
				"set IRONWATCH_TRUSTED_PROXIES to the proxy's address so the real client addresses are used",
				"proxy", strings.TrimPrefix(peer, "peer|"))
		}
		apiError(w, http.StatusTooManyRequests, "too_many_attempts", "")
		return
	}

	user, err := s.opt.Store.UserByUsername(r.Context(), username)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.internalError(w, err)
		return
	}
	ok := false
	switch {
	case err == nil && user.Source == store.SourceLocal:
		ok = auth.CheckPassword(user.PasswordHash, req.Password)
	case err == nil && user.Source == store.SourceOIDC:
		auth.CheckPasswordDummy(req.Password) // single sign-on only
	default:
		// unknown here or a directory account: ask the directory (a local account always wins)
		var lerr error
		user, ok, lerr = s.ldapLogin(r, username, req.Password)
		if lerr != nil {
			s.internalError(w, lerr)
			return
		}
		if !ok && errors.Is(err, store.ErrNotFound) {
			auth.CheckPasswordDummy(req.Password)
		}
	}
	if !ok || user.Disabled {
		s.throttle.Fail(key)
		s.accounts.Fail(account)
		if peer != "" {
			s.peers.Fail(peer)
		}
		s.audit(r, "auth.login_failed", username, nil)
		apiError(w, http.StatusUnauthorized, "invalid_credentials", "")
		return
	}
	if user.TOTPEnabled {
		// the failure counter is only reset once the second step succeeded,
		// so the password cannot be used to keep guessing codes
		// second step: a pending session that only allows POST /auth/login/mfa
		token, err := auth.NewSessionToken()
		if err == nil {
			err = s.opt.Store.CreatePendingSession(r.Context(), auth.HashToken(token), user.ID,
				time.Now().Add(mfaPendingTTL), r.UserAgent(), clientIP(r))
		}
		if err != nil {
			s.internalError(w, err)
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name: mfaCookie, Value: token, Path: publicurl.Path(r, "/api/v1/auth"), HttpOnly: true, Secure: s.secureCookie(r),
			SameSite: http.SameSiteStrictMode, MaxAge: int(mfaPendingTTL.Seconds()),
		})
		writeJSON(w, http.StatusOK, map[string]bool{"mfaRequired": true})
		return
	}
	s.throttle.Reset(key)
	s.accounts.Reset(account)
	s.startSession(w, r, user, nil)
}

// startSession logs the user in after all login steps succeeded.
func (s *Server) startSession(w http.ResponseWriter, r *http.Request, user store.User, details map[string]any) {
	if err := s.newSession(w, r, user); err != nil {
		s.internalError(w, err)
		return
	}
	r = r.WithContext(context.WithValue(r.Context(), userKey, user))
	s.audit(r, "auth.login", user.Username, details)
	_ = s.withMFAState(r.Context(), &user)
	writeJSON(w, http.StatusOK, user)
}

// newSession creates a session and sets its cookie.
func (s *Server) newSession(w http.ResponseWriter, r *http.Request, user store.User) error {
	token, err := auth.NewSessionToken()
	if err != nil {
		return err
	}
	if err := s.opt.Store.CreateSession(r.Context(), auth.HashToken(token), user.ID,
		time.Now().Add(sessionIdle), r.UserAgent(), clientIP(r)); err != nil {
		return err
	}
	_ = s.opt.Store.TouchLogin(r.Context(), user.ID)
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: token, Path: publicurl.Path(r, "/"), HttpOnly: true, Secure: s.secureCookie(r),
		SameSite: http.SameSiteStrictMode, MaxAge: int(sessionMaxAge.Seconds()),
	})
	return nil
}

// secureCookie reports whether cookies get the Secure attribute: always with IRONWATCH_COOKIE_SECURE,
// and otherwise whenever the browser reached Ironwatch via HTTPS (X-Forwarded-Proto from the gateway),
// so a TLS-terminating reverse proxy is enough even if the setting was forgotten.
func (s *Server) secureCookie(r *http.Request) bool {
	return s.opt.CookieSecure || publicurl.HTTPS(r)
}

func (s *Server) clearCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: "", Path: publicurl.Path(r, "/"), HttpOnly: true, Secure: s.secureCookie(r),
		SameSite: http.SameSiteStrictMode, MaxAge: -1,
	})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if err := s.opt.Store.DeleteSession(r.Context(), sessionHash(r)); err != nil {
		s.internalError(w, err)
		return
	}
	s.clearCookie(w, r)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, currentUser(r))
}

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Current string `json:"currentPassword"`
		New     string `json:"newPassword"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	user := currentUser(r)
	if user.Source != store.SourceLocal {
		// directory and single sign-on passwords are changed there
		apiError(w, http.StatusConflict, "external_account", "")
		return
	}
	if !auth.CheckPassword(user.PasswordHash, req.Current) {
		fieldError(w, "currentPassword", "wrong password")
		return
	}
	if req.New == req.Current {
		fieldError(w, "newPassword", "must differ from the current password")
		return
	}
	hash, err := auth.HashPassword(req.New)
	if err != nil {
		fieldError(w, "newPassword", err.Error())
		return
	}
	if err := s.opt.Store.SetPassword(r.Context(), user.ID, hash, false); err != nil {
		s.internalError(w, err)
		return
	}
	// log out all other sessions of this user
	if err := s.opt.Store.DeleteUserSessions(r.Context(), user.ID, sessionHash(r)); err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "user.password_changed", user.Username, nil)
	user.MustChangePassword = false
	writeJSON(w, http.StatusOK, user)
}
