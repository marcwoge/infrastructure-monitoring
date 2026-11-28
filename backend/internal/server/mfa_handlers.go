// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"time"

	"rsc.io/qr"

	"ironwatch/internal/auth"
	"ironwatch/internal/publicurl"
	"ironwatch/internal/store"
)

// Two-factor authentication (TOTP) for local accounts.
//
// Login: POST /auth/login checks the password. For users with TOTP it does not
// create a session but a short-lived pending one (own cookie) that only allows
// POST /auth/login/mfa with a code from the app or a recovery code.

const (
	mfaCookie      = "ironwatch_mfa"
	mfaPendingTTL  = 5 * time.Minute
	securityKey    = "security"
	policyCacheTTL = 30 * time.Second
)

// MFA policies: who must use two-factor authentication.
const (
	mfaNone   = "none"
	mfaAdmins = "admins"
	mfaAll    = "all"
)

type securitySettings struct {
	RequireMFA string `json:"requireMfa"`
}

func (s *Server) loadSecurity(ctx context.Context) (securitySettings, error) {
	ss := securitySettings{RequireMFA: mfaNone}
	if err := s.opt.Store.GetSetting(ctx, securityKey, &ss); err != nil && !errors.Is(err, store.ErrNotFound) {
		return ss, err
	}
	return ss, nil
}

func policyApplies(policy string, role store.Role) bool {
	return policy == mfaAll || (policy == mfaAdmins && role == store.RoleAdmin)
}

// mfaPolicy returns the 2FA policy (cached briefly: it is checked on every request).
func (s *Server) mfaPolicy(ctx context.Context) (string, error) {
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	if time.Now().Before(s.policyUntil) {
		return s.policy, nil
	}
	ss, err := s.loadSecurity(ctx)
	if err != nil {
		return "", err
	}
	s.policy, s.policyUntil = ss.RequireMFA, time.Now().Add(policyCacheTTL)
	return s.policy, nil
}

// withMFAState fills user.MFASetupRequired.
func (s *Server) withMFAState(ctx context.Context, u *store.User) error {
	// single sign-on users get their second factor from the identity provider
	if u.TOTPEnabled || u.Source == store.SourceOIDC {
		u.MFASetupRequired = false
		return nil
	}
	p, err := s.mfaPolicy(ctx)
	u.MFASetupRequired = err == nil && policyApplies(p, u.Role)
	return err
}

func (s *Server) getSecurity(w http.ResponseWriter, r *http.Request) {
	ss, err := s.loadSecurity(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ss)
}

func (s *Server) putSecurity(w http.ResponseWriter, r *http.Request) {
	var ss securitySettings
	if !decodeJSON(w, r, &ss) {
		return
	}
	if ss.RequireMFA != mfaNone && ss.RequireMFA != mfaAdmins && ss.RequireMFA != mfaAll {
		fieldError(w, "requireMfa", "none, admins or all")
		return
	}
	me := currentUser(r)
	if ss.RequireMFA != mfaNone && !me.TOTPEnabled {
		// otherwise the admin would lock themselves into the setup screen
		fieldError(w, "requireMfa", "set up two-factor authentication for your own account first")
		return
	}
	if err := s.opt.Store.PutSetting(r.Context(), securityKey, ss, &me.ID); err != nil {
		s.internalError(w, err)
		return
	}
	s.policyMu.Lock()
	s.policyUntil = time.Time{}
	s.policyMu.Unlock()
	s.audit(r, "settings.security_updated", "", map[string]any{"requireMfa": ss.RequireMFA})
	writeJSON(w, http.StatusOK, ss)
}

// ---------- own account ----------

func (s *Server) getTOTP(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	left, err := s.opt.Store.RecoveryCodesLeft(r.Context(), u.ID)
	if err != nil {
		s.internalError(w, err)
		return
	}
	p, err := s.mfaPolicy(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled": u.TOTPEnabled, "enabledAt": u.TOTPEnabledAt,
		"recoveryCodesLeft": left, "required": policyApplies(p, u.Role) && u.Source != store.SourceOIDC,
	})
}

func (s *Server) issuer(ctx context.Context) string {
	bs, _ := s.loadBrandingSettings(ctx)
	if name := strings.TrimSpace(bs.ProductName); name != "" {
		return strings.ReplaceAll(name, ":", " ")
	}
	return "Ironwatch"
}

func (s *Server) setupTOTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"currentPassword"`
	}
	if !decodeJSON(w, r, &req) || !s.requireVault(w) {
		return
	}
	u := currentUser(r)
	if u.TOTPEnabled {
		apiError(w, http.StatusConflict, "mfa_enabled", "")
		return
	}
	if !s.checkUserPassword(r, u, req.Password) {
		fieldError(w, "currentPassword", "wrong password")
		return
	}
	secret, err := auth.NewTOTPSecret()
	if err != nil {
		s.internalError(w, err)
		return
	}
	sealed, err := s.opt.Vault.SealRow(store.TableUsers, u.ID, secret)
	if err != nil {
		s.internalError(w, err)
		return
	}
	if err := s.opt.Store.StartTOTPSetup(r.Context(), u.ID, sealed); err != nil {
		s.internalError(w, err)
		return
	}
	uri := auth.TOTPURI(secret, s.issuer(r.Context()), u.Username)
	code, err := qr.Encode(uri, qr.M)
	if err != nil {
		s.internalError(w, err)
		return
	}
	code.Scale = 6
	writeJSON(w, http.StatusOK, map[string]string{
		"secret": auth.TOTPSecretText(secret),
		"uri":    uri,
		"qr":     "data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG()),
	})
}

func (s *Server) enableTOTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code string `json:"code"`
	}
	if !decodeJSON(w, r, &req) || !s.requireVault(w) {
		return
	}
	u := currentUser(r)
	d, err := s.opt.Store.TOTP(r.Context(), u.ID)
	if err != nil {
		s.internalError(w, err)
		return
	}
	if u.TOTPEnabled || d.Pending == nil {
		apiError(w, http.StatusConflict, "mfa_setup_expired", "")
		return
	}
	var secret []byte
	if err := s.opt.Vault.OpenRow(store.TableUsers, u.ID, d.Pending, &secret); err != nil {
		s.internalError(w, err)
		return
	}
	step, ok := auth.CheckTOTP(secret, req.Code, s.clock())
	if !ok {
		fieldError(w, "code", "invalid code")
		return
	}
	codes, hashes, err := newRecoveryCodes()
	if err != nil {
		s.internalError(w, err)
		return
	}
	if err := s.opt.Store.EnableTOTP(r.Context(), u.ID, d.Pending, step, hashes); errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusConflict, "mfa_setup_expired", "")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	// sessions that only knew the password are no longer enough
	if err := s.opt.Store.DeleteUserSessions(r.Context(), u.ID, sessionHash(r)); err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "user.mfa_enabled", u.Username, nil)
	now := time.Now().UTC()
	u.TOTPEnabled, u.TOTPEnabledAt, u.MFASetupRequired = true, &now, false
	writeJSON(w, http.StatusOK, map[string]any{"user": u, "recoveryCodes": codes})
}

func newRecoveryCodes() (codes []string, hashes [][]byte, err error) {
	codes, err = auth.NewRecoveryCodes()
	for _, c := range codes {
		hashes = append(hashes, auth.HashRecoveryCode(c))
	}
	return codes, hashes, err
}

// confirmTOTP checks password and current code for changes to an enabled 2FA.
func (s *Server) confirmTOTP(w http.ResponseWriter, r *http.Request, password, code string) bool {
	u := currentUser(r)
	if !u.TOTPEnabled {
		apiError(w, http.StatusConflict, "mfa_disabled", "")
		return false
	}
	if !s.checkUserPassword(r, u, password) {
		fieldError(w, "currentPassword", "wrong password")
		return false
	}
	if ok, err := s.checkCode(r.Context(), u.ID, code); err != nil {
		s.internalError(w, err)
		return false
	} else if !ok {
		fieldError(w, "code", "invalid code")
		return false
	}
	return true
}

// checkCode validates a TOTP code of an enabled secret and consumes its time step.
func (s *Server) checkCode(ctx context.Context, userID int64, code string) (bool, error) {
	if s.opt.Vault == nil {
		return false, errors.New("vault not configured")
	}
	d, err := s.opt.Store.TOTP(ctx, userID)
	if err != nil || d.Secret == nil {
		return false, err
	}
	var secret []byte
	if err := s.opt.Vault.OpenRow(store.TableUsers, userID, d.Secret, &secret); err != nil {
		return false, err
	}
	step, ok := auth.CheckTOTP(secret, code, s.clock())
	if !ok {
		return false, nil
	}
	return s.opt.Store.UseTOTPStep(ctx, userID, step)
}

func (s *Server) disableTOTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"currentPassword"`
		Code     string `json:"code"`
	}
	if !decodeJSON(w, r, &req) || !s.requireVault(w) {
		return
	}
	u := currentUser(r)
	p, err := s.mfaPolicy(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	if policyApplies(p, u.Role) {
		apiError(w, http.StatusConflict, "mfa_required", "")
		return
	}
	if !s.confirmTOTP(w, r, req.Password, req.Code) {
		return
	}
	if err := s.opt.Store.DisableTOTP(r.Context(), u.ID); err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "user.mfa_disabled", u.Username, nil)
	u.TOTPEnabled, u.TOTPEnabledAt = false, nil
	writeJSON(w, http.StatusOK, u)
}

func (s *Server) regenerateRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"currentPassword"`
		Code     string `json:"code"`
	}
	if !decodeJSON(w, r, &req) || !s.requireVault(w) {
		return
	}
	if !s.confirmTOTP(w, r, req.Password, req.Code) {
		return
	}
	u := currentUser(r)
	codes, hashes, err := newRecoveryCodes()
	if err == nil {
		err = s.opt.Store.ReplaceRecoveryCodes(r.Context(), u.ID, hashes)
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "user.mfa_recovery_codes", u.Username, nil)
	writeJSON(w, http.StatusOK, map[string]any{"recoveryCodes": codes})
}

// ---------- login, second step ----------

func (s *Server) loginMFA(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code         string `json:"code"`
		RecoveryCode string `json:"recoveryCode"`
	}
	if !decodeJSON(w, r, &req) || !s.requireVault(w) {
		return
	}
	cookie, err := r.Cookie(mfaCookie)
	if err != nil || cookie.Value == "" {
		apiError(w, http.StatusUnauthorized, "mfa_expired", "")
		return
	}
	pending := auth.HashToken(cookie.Value)
	user, err := s.opt.Store.PendingSessionUser(r.Context(), pending)
	if errors.Is(err, store.ErrNotFound) {
		s.clearMFACookie(w, r)
		apiError(w, http.StatusUnauthorized, "mfa_expired", "")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	// per client and per account (independent of the address, against distributed guessing)
	key, account := clientIP(r)+"|"+user.Username, "mfa|"+user.Username
	if !s.throttle.Allowed(key) || !s.throttle.Allowed(account) {
		apiError(w, http.StatusTooManyRequests, "too_many_attempts", "")
		return
	}
	method := "totp"
	var ok bool
	if strings.TrimSpace(req.RecoveryCode) != "" {
		method = "recovery_code"
		ok, err = s.opt.Store.UseRecoveryCode(r.Context(), user.ID, auth.HashRecoveryCode(req.RecoveryCode))
	} else {
		ok, err = s.checkCode(r.Context(), user.ID, req.Code)
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	if !ok {
		s.throttle.Fail(key)
		s.throttle.Fail(account)
		s.audit(r, "auth.mfa_failed", user.Username, map[string]any{"method": method})
		apiError(w, http.StatusUnauthorized, "invalid_code", "")
		return
	}
	s.throttle.Reset(key)
	s.throttle.Reset(account)
	s.accounts.Reset("login|" + user.Username)
	_ = s.opt.Store.DeleteSession(r.Context(), pending)
	s.clearMFACookie(w, r)
	s.startSession(w, r, user, map[string]any{"mfa": method})
}

func (s *Server) clearMFACookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name: mfaCookie, Value: "", Path: publicurl.Path(r, "/api/v1/auth"), HttpOnly: true, Secure: s.secureCookie(r),
		SameSite: http.SameSiteStrictMode, MaxAge: -1,
	})
}

// ---------- admin ----------

// resetUserTOTP removes the 2FA of another user (lost phone); they set it up again at the next login if required.
func (s *Server) resetUserTOTP(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if id == currentUser(r).ID {
		apiError(w, http.StatusConflict, "own_account", "")
		return
	}
	target, err := s.opt.Store.UserByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	if err == nil {
		err = s.opt.Store.DisableTOTP(r.Context(), id)
	}
	if err == nil {
		err = s.opt.Store.DeleteUserSessions(r.Context(), id, nil)
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "user.mfa_reset", target.Username, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) clock() time.Time { return time.Now().Add(time.Duration(s.clockOffset.Load())) }

func (s *Server) requireVault(w http.ResponseWriter) bool {
	if s.opt.Vault == nil {
		apiError(w, http.StatusServiceUnavailable, "unavailable", "secret storage not configured")
		return false
	}
	return true
}
