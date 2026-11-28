// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"encoding/base32"
	"strings"
	"testing"
	"time"

	"ironwatch/internal/auth"
)

// totpSecret decodes the secret shown for manual entry.
func totpSecret(t *testing.T, text string) []byte {
	t.Helper()
	b, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ReplaceAll(text, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// setupTOTP enables 2FA for a logged-in client and returns its secret and recovery codes.
func setupTOTP(t *testing.T, c *client, password string, now time.Time) ([]byte, []string) {
	t.Helper()
	r := c.expect("POST", "/api/v1/auth/totp/setup", map[string]string{"currentPassword": password}, 200)
	if !strings.HasPrefix(r.body["uri"].(string), "otpauth://totp/") || !strings.HasPrefix(r.body["qr"].(string), "data:image/png;base64,") {
		t.Fatalf("setup: %s", r.raw)
	}
	secret := totpSecret(t, r.body["secret"].(string))
	en := c.expect("POST", "/api/v1/auth/totp/enable", map[string]string{"code": auth.TOTPCode(secret, now)}, 200)
	var codes []string
	for _, x := range en.body["recoveryCodes"].([]any) {
		codes = append(codes, x.(string))
	}
	return secret, codes
}

func TestTOTPLoginFlow(t *testing.T) {
	e := newEnv(t)
	a := e.adminClient()
	const pw = "admin-new-password"
	other := e.client() // a second session of the admin, logged out by enabling 2FA
	other.expect("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": pw}, 200)

	// policy needs the admin's own 2FA first
	if r := a.call("PUT", "/api/v1/settings/security", map[string]string{"requireMfa": "admins"}); r.body["field"] != "requireMfa" {
		t.Fatalf("policy without own 2FA: %s", r.raw)
	}
	if r := a.call("POST", "/api/v1/auth/totp/setup", map[string]string{"currentPassword": "wrong"}); r.body["field"] != "currentPassword" {
		t.Fatalf("%s", r.raw)
	}
	a.expect("POST", "/api/v1/auth/totp/setup", map[string]string{"currentPassword": pw}, 200)
	if r := a.call("POST", "/api/v1/auth/totp/enable", map[string]string{"code": "000000"}); r.body["field"] != "code" {
		t.Fatalf("wrong code: %s", r.raw)
	}

	now := time.Now()
	secret, codes := setupTOTP(t, a, pw, now)
	if len(codes) != auth.RecoveryCodeCount {
		t.Fatalf("codes: %v", codes)
	}
	other.expect("GET", "/api/v1/auth/me", nil, 401)
	st := a.expect("GET", "/api/v1/auth/totp", nil, 200)
	if st.body["enabled"] != true || st.body["recoveryCodesLeft"] != float64(10) {
		t.Fatalf("%s", st.raw)
	}

	// password alone gives no session
	c := e.client()
	if r := c.expect("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": pw}, 200); r.body["mfaRequired"] != true || r.body["id"] != nil {
		t.Fatalf("%s", r.raw)
	}
	c.expect("GET", "/api/v1/auth/me", nil, 401)
	// the code used for enabling cannot be used again (replay)
	if r := c.call("POST", "/api/v1/auth/login/mfa", map[string]string{"code": auth.TOTPCode(secret, now)}); r.body["error"] != "invalid_code" {
		t.Fatalf("replay: %s", r.raw)
	}
	e.srv.clockOffset.Store(int64(30 * time.Second))
	if r := c.expect("POST", "/api/v1/auth/login/mfa", map[string]string{"code": auth.TOTPCode(secret, now.Add(30*time.Second))}, 200); r.body["username"] != "admin" {
		t.Fatalf("%s", r.raw)
	}
	c.expect("GET", "/api/v1/status", nil, 200)
	// the pending session is gone
	if r := c.call("POST", "/api/v1/auth/login/mfa", map[string]string{"code": "123456"}); r.body["error"] != "mfa_expired" {
		t.Fatalf("%s", r.raw)
	}

	// recovery codes work exactly once
	rc := e.client()
	rc.expect("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": pw}, 200)
	rc.expect("POST", "/api/v1/auth/login/mfa", map[string]string{"recoveryCode": strings.ToUpper(codes[0])}, 200)
	rc2 := e.client()
	rc2.expect("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": pw}, 200)
	rc2.expect("POST", "/api/v1/auth/login/mfa", map[string]string{"recoveryCode": codes[0]}, 401)
	if r := a.expect("GET", "/api/v1/auth/totp", nil, 200); r.body["recoveryCodesLeft"] != float64(9) {
		t.Fatalf("%s", r.raw)
	}

	// policy: everybody; a viewer without 2FA has to set it up before using anything
	a.expect("PUT", "/api/v1/settings/security", map[string]string{"requireMfa": "all"}, 200)
	r := a.expect("POST", "/api/v1/users", map[string]any{"username": "view", "role": "viewer"}, 201)
	viewerID := r.body["user"].(map[string]any)["id"].(float64)
	v := e.client()
	v.expect("POST", "/api/v1/auth/login", map[string]string{"username": "view", "password": r.body["temporaryPassword"].(string)}, 200)
	v.expect("POST", "/api/v1/auth/password", map[string]string{"currentPassword": r.body["temporaryPassword"].(string), "newPassword": "viewer-own-password"}, 200)
	if r := v.call("GET", "/api/v1/hosts", nil); r.body["error"] != "mfa_setup_required" {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	if r := v.expect("GET", "/api/v1/auth/me", nil, 200); r.body["mfaSetupRequired"] != true {
		t.Fatalf("%s", r.raw)
	}
	setupTOTP(t, v, "viewer-own-password", now.Add(30*time.Second))
	v.expect("GET", "/api/v1/hosts", nil, 200)
	// required by the policy: cannot be switched off by the user
	v.expect("POST", "/api/v1/auth/totp/disable", map[string]string{"currentPassword": "viewer-own-password", "code": "000000"}, 409)

	// admin reset (lost phone): 2FA removed, sessions ended
	a.expect("DELETE", "/api/v1/users/"+itoa(int64(viewerID))+"/totp", nil, 204)
	v.expect("GET", "/api/v1/auth/me", nil, 401)
	myID := a.expect("GET", "/api/v1/auth/me", nil, 200).body["id"].(float64)
	a.expect("DELETE", "/api/v1/users/"+itoa(int64(myID))+"/totp", nil, 409)
	for _, u := range a.expect("GET", "/api/v1/users", nil, 200).body["users"].([]any) {
		m := u.(map[string]any)
		if want := m["username"] == "admin"; m["totpEnabled"] != want {
			t.Fatalf("totpEnabled: %v", m)
		}
	}

	// new recovery codes and switching off need password and a fresh code
	a.expect("PUT", "/api/v1/settings/security", map[string]string{"requireMfa": "none"}, 200)
	e.srv.clockOffset.Store(int64(60 * time.Second))
	if r := a.call("POST", "/api/v1/auth/totp/recovery-codes", map[string]string{"currentPassword": pw, "code": auth.TOTPCode(secret, now.Add(30*time.Second))}); r.body["field"] != "code" {
		t.Fatalf("used code accepted: %s", r.raw)
	}
	a.expect("POST", "/api/v1/auth/totp/recovery-codes", map[string]string{"currentPassword": pw, "code": auth.TOTPCode(secret, now.Add(60*time.Second))}, 200)
	if r := a.expect("GET", "/api/v1/auth/totp", nil, 200); r.body["recoveryCodesLeft"] != float64(10) {
		t.Fatalf("%s", r.raw)
	}
	e.srv.clockOffset.Store(int64(90 * time.Second))
	a.expect("POST", "/api/v1/auth/totp/disable", map[string]string{"currentPassword": pw, "code": auth.TOTPCode(secret, now.Add(90*time.Second))}, 200)
	n := e.client()
	if r := n.expect("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": pw}, 200); r.body["username"] != "admin" {
		t.Fatalf("login without 2FA: %s", r.raw)
	}

	audit := a.expect("GET", "/api/v1/audit", nil, 200)
	for _, action := range []string{"user.mfa_enabled", "auth.mfa_failed", "user.mfa_reset", "user.mfa_recovery_codes", "user.mfa_disabled", "settings.security_updated"} {
		if !containsAction(audit.body, action) {
			t.Fatalf("audit %s missing", action)
		}
	}
}

func TestTOTPThrottle(t *testing.T) {
	e := newEnv(t)
	a := e.adminClient()
	setupTOTP(t, a, "admin-new-password", time.Now())
	c := e.client()
	c.expect("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": "admin-new-password"}, 200)
	for i := 0; i < 10; i++ {
		c.expect("POST", "/api/v1/auth/login/mfa", map[string]string{"code": "000000"}, 401)
	}
	// logging in again with the right password does not reset the counter
	c.expect("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": "admin-new-password"}, 429)
	if r := c.call("POST", "/api/v1/auth/login/mfa", map[string]string{"code": "000000"}); r.status != 429 {
		t.Fatalf("%d %s", r.status, r.raw)
	}
}
