// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

// Integration tests against a real PostgreSQL (see package testdb); they are
// skipped when IRONWATCH_TEST_DATABASE_URL is not set.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"ironwatch/internal/agentcfg"
	"ironwatch/internal/alerting"
	"ironwatch/internal/extensions"
	"ironwatch/internal/netguard"
	"ironwatch/internal/notify"
	"ironwatch/internal/store"
	"ironwatch/internal/testdb"
	"ironwatch/internal/upstream"
	"ironwatch/internal/vault"
)

type fakeEngines struct {
	mu           sync.Mutex
	wazuhEnabled bool
}

func (f *fakeEngines) Status(context.Context) []upstream.ComponentStatus {
	return []upstream.ComponentStatus{{ID: "victoriametrics", State: upstream.StateUp}}
}

func (f *fakeEngines) SetWazuhEnabled(on bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.wazuhEnabled = on
}

type env struct {
	t       *testing.T
	ts      *httptest.Server
	st      *store.Store
	engines *fakeEngines
	data    *fakeData
	srv     *Server
}

const adminPW = "initial-admin-pw"

func newEnv(t *testing.T) *env {
	t.Helper()
	return newEnvWith(t, testdb.New(t))
}

// newEnvWithURL also returns the URL of the test database (see testdb.Exec).
func newEnvWithURL(t *testing.T) (*env, string) {
	t.Helper()
	st, dbURL := testdb.NewWithURL(t)
	return newEnvWith(t, st), dbURL
}

func newEnvWith(t *testing.T, st *store.Store) *env {
	t.Helper()
	ctx := context.Background()
	if created, err := EnsureAdmin(ctx, st, "admin", adminPW); err != nil || !created {
		t.Fatalf("EnsureAdmin: %v %v", created, err)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	v, _ := vault.New("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	eng := &fakeEngines{}
	data := &fakeData{}
	agentSvc := agentcfg.NewService(st, v, log, "central-secret", "http://vm/api/v1/write", "http://vl/push")
	extMgr := extensions.NewManager(st, v, log, "http://127.0.0.1:1")
	if err := extMgr.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	srv := New(Options{
		AgentModule: agentSvc,
		AgentAuth:   agentSvc,
		Engines:     eng, Store: st, Log: log,
		WazuhAdminPassword: "wazuh-admin-secret",
		NtfyAppPassword:    "ntfy-app-secret",
		Notifier:           alerting.NewNotifier(st, v, notify.Options{}, log),
		NetGuard:           netguard.New(),
		MetricsAuth:        "Basic vm",
		LogsAuth:           "Basic vl",
		Vault:              v,
		Data:               data,
		Extensions:         extMgr,
	})
	if err := srv.LoadIntegrations(ctx); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &env{t: t, ts: ts, st: st, engines: eng, data: data, srv: srv}
}

type client struct {
	e    *env
	http *http.Client
}

func (e *env) client() *client {
	jar, _ := cookiejar.New(nil)
	return &client{e: e, http: &http.Client{Jar: jar}}
}

type resp struct {
	status int
	body   map[string]any
	raw    []byte
	header http.Header
}

func (c *client) do(method, path string, body any, csrf bool) resp {
	c.e.t.Helper()
	var rd io.Reader
	ct := ""
	switch b := body.(type) {
	case nil:
	case []byte:
		rd = bytes.NewReader(b)
		ct = "application/octet-stream"
	default:
		j, _ := json.Marshal(b)
		rd = bytes.NewReader(j)
		ct = "application/json"
	}
	req, _ := http.NewRequest(method, c.e.ts.URL+path, rd)
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	if csrf {
		req.Header.Set(csrfHeader, csrfValue)
	}
	res, err := c.http.Do(req)
	if err != nil {
		c.e.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	out := resp{status: res.StatusCode, raw: raw, header: res.Header}
	_ = json.Unmarshal(raw, &out.body)
	return out
}

func (c *client) call(method, path string, body any) resp { return c.do(method, path, body, true) }

func (c *client) expect(method, path string, body any, status int) resp {
	c.e.t.Helper()
	r := c.call(method, path, body)
	if r.status != status {
		c.e.t.Fatalf("%s %s: status %d, want %d: %s", method, path, r.status, status, r.raw)
	}
	return r
}

func (c *client) login(user, pw string) resp {
	return c.call("POST", "/api/v1/auth/login", map[string]string{"username": user, "password": pw})
}

// adminClient returns a logged-in admin that has already changed the initial password.
func (e *env) adminClient() *client {
	c := e.client()
	c.expect("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": adminPW}, 200)
	c.expect("POST", "/api/v1/auth/password", map[string]string{"currentPassword": adminPW, "newPassword": "admin-new-password"}, 200)
	return c
}

func TestBootstrapAndForcedPasswordChange(t *testing.T) {
	e := newEnv(t)
	c := e.client()

	c.expect("GET", "/api/v1/status", nil, 401)
	if r := c.login("admin", "wrong-password"); r.status != 401 || r.body["error"] != "invalid_credentials" {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	r := c.expect("POST", "/api/v1/auth/login", map[string]string{"username": " Admin ", "password": adminPW}, 200)
	if r.body["mustChangePassword"] != true {
		t.Fatal("initial admin must change password")
	}
	if r := c.call("GET", "/api/v1/status", nil); r.body["error"] != "password_change_required" {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	c.expect("GET", "/api/v1/auth/me", nil, 200)

	if r := c.call("POST", "/api/v1/auth/password", map[string]string{"currentPassword": "nope", "newPassword": "long-enough-pw"}); r.body["field"] != "currentPassword" {
		t.Fatalf("%s", r.raw)
	}
	if r := c.call("POST", "/api/v1/auth/password", map[string]string{"currentPassword": adminPW, "newPassword": "short"}); r.body["field"] != "newPassword" {
		t.Fatalf("%s", r.raw)
	}
	if r := c.call("POST", "/api/v1/auth/password", map[string]string{"currentPassword": adminPW, "newPassword": adminPW}); r.body["field"] != "newPassword" {
		t.Fatalf("%s", r.raw)
	}
	c.expect("POST", "/api/v1/auth/password", map[string]string{"currentPassword": adminPW, "newPassword": "admin-new-password"}, 200)
	c.expect("GET", "/api/v1/status", nil, 200)
	c.expect("GET", "/api/v1/hosts", nil, 200)

	// the env password is ignored once users exist
	if created, err := EnsureAdmin(context.Background(), e.st, "admin", "other-password!"); err != nil || created {
		t.Fatalf("%v %v", created, err)
	}
	c.expect("POST", "/api/v1/auth/logout", nil, 204)
	c.expect("GET", "/api/v1/auth/me", nil, 401)
}

func TestEnsureAdminRequiresPassword(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	if _, err := e.st.CountUsers(ctx); err != nil {
		t.Fatal(err)
	}
	users, _ := e.st.ListUsers(ctx)
	_ = e.st.DeleteUser(ctx, users[0].ID)
	if _, err := EnsureAdmin(ctx, e.st, "admin", ""); err == nil {
		t.Fatal("expected error without password")
	}
	if _, err := EnsureAdmin(ctx, e.st, "admin", "short"); err == nil {
		t.Fatal("expected error for short password")
	}
}

func TestLoginThrottle(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	for i := 0; i < 10; i++ {
		c.login("admin", "wrong-password")
	}
	if r := c.login("admin", adminPW); r.status != 429 {
		t.Fatalf("expected 429, got %d", r.status)
	}
}

func TestCSRFHeaderRequired(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	r := c.do("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": adminPW}, false)
	if r.status != 403 || r.body["error"] != "csrf" {
		t.Fatalf("%d %s", r.status, r.raw)
	}
}

func TestUsersAndRoles(t *testing.T) {
	e := newEnv(t)
	a := e.adminClient()

	if r := a.call("POST", "/api/v1/users", map[string]string{"username": "X", "role": "viewer"}); r.body["field"] != "username" {
		t.Fatalf("%s", r.raw)
	}
	if r := a.call("POST", "/api/v1/users", map[string]string{"username": "eve", "role": "root"}); r.body["field"] != "role" {
		t.Fatalf("%s", r.raw)
	}
	r := a.expect("POST", "/api/v1/users", map[string]string{"username": "Viewer.One", "displayName": "V", "role": "viewer"}, 201)
	tmp := r.body["temporaryPassword"].(string)
	vid := int64(r.body["user"].(map[string]any)["id"].(float64))
	a.expect("POST", "/api/v1/users", map[string]string{"username": "viewer.one", "role": "viewer"}, 422)

	v := e.client()
	v.expect("POST", "/api/v1/auth/login", map[string]string{"username": "viewer.one", "password": tmp}, 200)
	v.expect("GET", "/api/v1/status", nil, 403) // must change first
	v.expect("POST", "/api/v1/auth/password", map[string]string{"currentPassword": tmp, "newPassword": "viewer-own-password"}, 200)
	v.expect("GET", "/api/v1/status", nil, 200)
	v.expect("GET", "/api/v1/users", nil, 403)
	v.expect("GET", "/api/v1/settings/branding", nil, 403)

	// admin resets the viewer's password: viewer is logged out and must change again
	r = a.expect("POST", "/api/v1/users/"+itoa(vid)+"/reset-password", nil, 200)
	v.expect("GET", "/api/v1/status", nil, 401)
	v.expect("POST", "/api/v1/auth/login", map[string]string{"username": "viewer.one", "password": r.body["temporaryPassword"].(string)}, 200)
	v.expect("GET", "/api/v1/status", nil, 403)

	// disabling kills sessions and blocks login
	a.expect("PATCH", "/api/v1/users/"+itoa(vid), map[string]any{"disabled": true}, 200)
	v.expect("GET", "/api/v1/auth/me", nil, 401)
	if r := v.login("viewer.one", r.body["temporaryPassword"].(string)); r.status != 401 {
		t.Fatalf("disabled user logged in: %d", r.status)
	}

	a.expect("PATCH", "/api/v1/users/"+itoa(vid), map[string]any{"role": "operator", "disabled": false}, 200)
	a.expect("DELETE", "/api/v1/users/"+itoa(vid), nil, 204)
	a.expect("DELETE", "/api/v1/users/"+itoa(vid), nil, 404)
}

func TestAdminLockoutProtection(t *testing.T) {
	e := newEnv(t)
	a := e.adminClient()
	me := a.expect("GET", "/api/v1/auth/me", nil, 200)
	myID := itoa(int64(me.body["id"].(float64)))

	if r := a.call("PATCH", "/api/v1/users/"+myID, map[string]any{"role": "viewer"}); r.body["error"] != "self_lockout" {
		t.Fatalf("%s", r.raw)
	}
	if r := a.call("PATCH", "/api/v1/users/"+myID, map[string]any{"disabled": true}); r.body["error"] != "self_lockout" {
		t.Fatalf("%s", r.raw)
	}
	if r := a.call("DELETE", "/api/v1/users/"+myID, nil); r.body["error"] != "self_lockout" {
		t.Fatalf("%s", r.raw)
	}

	// a second admin cannot remove the first one while it is the last *other* active admin… but can once two exist
	r := a.expect("POST", "/api/v1/users", map[string]string{"username": "admin2", "role": "admin"}, 201)
	b := e.client()
	b.expect("POST", "/api/v1/auth/login", map[string]string{"username": "admin2", "password": r.body["temporaryPassword"].(string)}, 200)
	b.expect("POST", "/api/v1/auth/password", map[string]string{"currentPassword": r.body["temporaryPassword"].(string), "newPassword": "admin2-password"}, 200)
	b.expect("PATCH", "/api/v1/users/"+myID, map[string]any{"role": "viewer"}, 200)
	// now admin2 is the only admin and cannot be demoted by anyone
	id2 := itoa(int64(r.body["user"].(map[string]any)["id"].(float64)))
	if r := b.call("PATCH", "/api/v1/users/"+id2, map[string]any{"role": "viewer"}); r.body["error"] != "self_lockout" {
		t.Fatalf("%s", r.raw)
	}
}

func TestTenantsTokensAndIngestAuth(t *testing.T) {
	e := newEnv(t)
	a := e.adminClient()

	a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "Bad Slug", "name": "x"}, 422)
	tr := a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "acme", "name": "Acme GmbH"}, 201)
	tid := int64(tr.body["id"].(float64))
	a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "acme", "name": "dup"}, 422)
	a.expect("PATCH", "/api/v1/tenants/"+itoa(tid), map[string]string{"name": "Acme AG"}, 204)

	a.expect("POST", "/api/v1/agent-tokens", map[string]any{"tenantId": 9999, "name": "x"}, 422)
	kr := a.expect("POST", "/api/v1/agent-tokens", map[string]any{"tenantId": tid, "name": "Server room"}, 201)
	token := kr.body["token"].(string)
	if !strings.HasPrefix(token, "iw_") || !strings.HasPrefix(token, kr.body["prefix"].(string)) {
		t.Fatalf("token %q", token)
	}
	list := a.expect("GET", "/api/v1/agent-tokens", nil, 200)
	if bytes.Contains(list.raw, []byte(token)) {
		t.Fatal("token must never be listed")
	}

	ingest := func(tok string) resp {
		req, _ := http.NewRequest("GET", e.ts.URL+"/internal/ingest-auth", nil)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return resp{status: res.StatusCode, header: res.Header}
	}
	if r := ingest(token); r.status != 200 || r.header.Get(tenantHeader) != "acme" ||
		r.header.Get("X-Ironwatch-Metrics-Auth") != "Basic vm" || r.header.Get("X-Ironwatch-Logs-Auth") != "Basic vl" {
		t.Fatalf("ingest auth: %d %v", r.status, r.header)
	}
	for _, bad := range []string{"", "iw_wrong", "not-a-token"} {
		if r := ingest(bad); r.status != 401 {
			t.Fatalf("%q accepted", bad)
		}
	}

	tl := a.expect("GET", "/api/v1/tenants", nil, 200)
	if tl.body["tenants"].([]any)[0].(map[string]any)["activeTokens"].(float64) != 1 {
		t.Fatalf("%s", tl.raw)
	}
	a.expect("DELETE", "/api/v1/tenants/"+itoa(tid), nil, 409)

	a.expect("DELETE", "/api/v1/agent-tokens/"+itoa(int64(kr.body["id"].(float64))), nil, 204)
	if r := ingest(token); r.status != 401 {
		t.Fatal("revoked token still accepted (cache must be cleared)")
	}
}

func TestBrandingFlow(t *testing.T) {
	e := newEnv(t)
	anon := e.client()
	r := anon.expect("GET", "/api/v1/branding", nil, 200)
	if r.body["productName"] != "Ironwatch" {
		t.Fatalf("%s", r.raw)
	}

	a := e.adminClient()
	if r := a.call("PUT", "/api/v1/settings/branding", map[string]string{"primaryColor": "red"}); r.body["field"] != "primaryColor" {
		t.Fatalf("%s", r.raw)
	}
	a.expect("PUT", "/api/v1/settings/branding", map[string]string{"productName": "  Acme Monitor "}, 200)

	if r := a.call("PUT", "/api/v1/settings/branding/logo", []byte("<html><script>x</script></html>")); r.status != 422 {
		t.Fatalf("html accepted: %d", r.status)
	}
	svg := []byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"/>`)
	a.expect("PUT", "/api/v1/settings/branding/logo", svg, 200)
	a.expect("PUT", "/api/v1/settings/branding/unknown", svg, 404)

	r = anon.expect("GET", "/api/v1/branding", nil, 200)
	logo := r.body["logoUrl"].(string)
	if r.body["productName"] != "Acme Monitor" || !strings.HasPrefix(logo, "/api/v1/branding/logo?v=") || r.body["faviconUrl"] != logo {
		t.Fatalf("%s", r.raw)
	}
	ar := anon.expect("GET", logo, nil, 200)
	if !bytes.Equal(ar.raw, svg) || ar.header.Get("Content-Type") != "image/svg+xml" || !strings.Contains(ar.header.Get("Content-Security-Policy"), "sandbox") {
		t.Fatalf("asset: %v", ar.header)
	}

	a.expect("DELETE", "/api/v1/settings/branding/logo", nil, 200)
	anon.expect("GET", "/api/v1/branding/logo", nil, 404)
	if r := anon.expect("GET", "/api/v1/branding", nil, 200); r.body["logoUrl"] != "/branding/logo.svg" {
		t.Fatalf("%s", r.raw)
	}
}

func TestIntegrationsAndAudit(t *testing.T) {
	e := newEnv(t)
	if !e.engines.wazuhEnabled {
		t.Fatal("wazuh must be enabled by default")
	}
	a := e.adminClient()
	a.expect("PUT", "/api/v1/settings/integrations", map[string]any{"wazuh": map[string]any{"enabled": true, "dashboardUrl": "javascript:x"}}, 422)
	a.expect("PUT", "/api/v1/settings/integrations", map[string]any{"wazuh": map[string]any{"enabled": false, "dashboardUrl": "https://localhost:8443"}}, 200)
	if e.engines.wazuhEnabled {
		t.Fatal("toggle not applied")
	}
	r := a.expect("GET", "/api/v1/settings/integrations", nil, 200)
	if r.body["settings"].(map[string]any)["wazuh"].(map[string]any)["dashboardUrl"] != "https://localhost:8443" {
		t.Fatalf("%s", r.raw)
	}
	cr := a.expect("POST", "/api/v1/settings/integrations/wazuh/credentials", nil, 200)
	if cr.body["password"] != "wazuh-admin-secret" {
		t.Fatalf("%s", cr.raw)
	}

	al := a.expect("GET", "/api/v1/audit", nil, 200)
	for _, action := range []string{"auth.login", "user.password_changed", "settings.integrations_updated", "settings.wazuh_credentials_revealed"} {
		if !bytes.Contains(al.raw, []byte(`"`+action+`"`)) {
			t.Errorf("audit log misses %s", action)
		}
	}
	if bytes.Contains(al.raw, []byte("wazuh-admin-secret")) {
		t.Fatal("secret leaked into audit log")
	}
}

func TestMiscRoutes(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	c.expect("GET", "/healthz", nil, 200)
	c.expect("GET", "/api/v1/version", nil, 200)
	c.expect("GET", "/api/v1/nope", nil, 404)
	if r := c.call("DELETE", "/api/v1/version", nil); r.status != 405 {
		t.Fatalf("got %d", r.status)
	}
	c.expect("GET", "/api/v1/version", nil, 200)
	r := c.expect("GET", "/metrics", nil, 200)
	if !bytes.Contains(r.raw, []byte(`ironwatch_http_requests_total{route="GET /api/v1/version",code="200"} 2`)) {
		t.Fatalf("%s", r.raw)
	}
}

func TestHostsRegistry(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	_ = e.st.UpsertHost(ctx, store.HostRecord{Tenant: "acme", Host: "srv-a", OS: "linux", LastSeen: time.Now()})
	_ = e.st.UpsertHost(ctx, store.HostRecord{Tenant: "acme", Host: "srv-b", OS: "windows", LastSeen: time.Now().Add(-time.Hour)})
	a := e.adminClient()
	r := a.expect("GET", "/api/v1/hosts", nil, 200)
	hosts := r.body["hosts"].([]any)
	if len(hosts) != 2 || hosts[0].(map[string]any)["online"] != true || hosts[1].(map[string]any)["online"] != false {
		t.Fatalf("%s", r.raw)
	}
	id := itoa(int64(hosts[1].(map[string]any)["id"].(float64)))
	a.expect("DELETE", "/api/v1/hosts/"+id, nil, 204)
	a.expect("DELETE", "/api/v1/hosts/"+id, nil, 404)
}

func TestRulesAndAlerts(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a := e.adminClient()

	r := a.expect("GET", "/api/v1/alert-rules", nil, 200)
	if len(r.body["rules"].([]any)) != 40 || !bytes.Contains(r.raw, []byte(`"unit":"%"`)) || !bytes.Contains(r.raw, []byte(`"unit":"d"`)) ||
		!bytes.Contains(r.raw, []byte(`"kind":"cpu_unusual","enabled":true,"severity":"warning","threshold":2,"forSeconds":900`)) {
		t.Fatalf("%s", r.raw)
	}
	// baseline rules: the threshold is a factor over the usual value (1.2–20)
	if r := a.call("PUT", "/api/v1/alert-rules/cpu_unusual", map[string]any{"enabled": true, "severity": "warning", "threshold": 1.1, "forSeconds": 900}); r.body["field"] != "threshold" {
		t.Fatalf("%s", r.raw)
	}
	a.expect("PUT", "/api/v1/alert-rules/cpu_unusual", map[string]any{"enabled": true, "severity": "warning", "threshold": 2.5, "forSeconds": 900}, 200)
	// AD replication: failures in a row (whole numbers 0–100), by default from the second one
	if !bytes.Contains(r.raw, []byte(`"kind":"ad_replication","enabled":true,"severity":"critical","threshold":1,"forSeconds":900`)) ||
		!bytes.Contains(r.raw, []byte(`"unit":"count"`)) {
		t.Fatalf("%s", r.raw)
	}
	for _, th := range []float64{-1, 1.5, 101} {
		if r := a.call("PUT", "/api/v1/alert-rules/ad_replication", map[string]any{"enabled": true, "severity": "critical", "threshold": th, "forSeconds": 900}); r.body["field"] != "threshold" {
			t.Fatalf("%v: %s", th, r.raw)
		}
	}
	a.expect("PUT", "/api/v1/alert-rules/ad_replication", map[string]any{"enabled": true, "severity": "critical", "threshold": 3, "forSeconds": 900}, 200)
	a.expect("PUT", "/api/v1/alert-rules/cpu_high", map[string]any{"enabled": true, "severity": "fatal", "threshold": 80, "forSeconds": 60}, 422)
	if r := a.call("PUT", "/api/v1/alert-rules/cpu_high", map[string]any{"enabled": true, "severity": "critical", "threshold": 120, "forSeconds": 60}); r.body["field"] != "threshold" {
		t.Fatalf("%s", r.raw)
	}
	a.expect("PUT", "/api/v1/alert-rules/cpu_high", map[string]any{"enabled": false, "severity": "critical", "threshold": 80, "forSeconds": 60}, 200)
	a.expect("PUT", "/api/v1/alert-rules/nope", map[string]any{"enabled": true, "severity": "info", "threshold": 1, "forSeconds": 0}, 404)

	now := time.Now()
	v := 99.0
	id, err := e.st.InsertAlert(ctx, store.Alert{Fingerprint: "fp", RuleKind: "disk_full", Severity: "warning", Status: "firing",
		Tenant: "acme", Host: "srv-a", Subject: "/", Value: &v, StartedAt: now, FiringAt: &now})
	if err != nil {
		t.Fatal(err)
	}
	// viewers can read but not acknowledge; operators and admins can
	ur := a.expect("POST", "/api/v1/users", map[string]string{"username": "viewer", "role": "viewer"}, 201)
	viewer := e.client()
	tmp := ur.body["temporaryPassword"].(string)
	viewer.expect("POST", "/api/v1/auth/login", map[string]string{"username": "viewer", "password": tmp}, 200)
	viewer.expect("POST", "/api/v1/auth/password", map[string]string{"currentPassword": tmp, "newPassword": "viewer-password"}, 200)
	lr := viewer.expect("GET", "/api/v1/alerts", nil, 200)
	if len(lr.body["open"].([]any)) != 1 {
		t.Fatalf("%s", lr.raw)
	}
	viewer.expect("POST", "/api/v1/alerts/"+itoa(id)+"/ack", nil, 403)
	ar := a.expect("POST", "/api/v1/alerts/"+itoa(id)+"/ack", nil, 200)
	if ar.body["ackedBy"] != "admin" {
		t.Fatalf("%s", ar.raw)
	}
	a.expect("POST", "/api/v1/alerts/"+itoa(id)+"/ack", nil, 409)

	// acknowledging an incident acknowledges all its alerts
	id2, err := e.st.InsertAlert(ctx, store.Alert{Fingerprint: "fp2", RuleKind: "cpu_high", Severity: "critical", Status: "firing",
		Tenant: "acme", Host: "srv-a", Value: &v, StartedAt: now, FiringAt: &now})
	if err != nil {
		t.Fatal(err)
	}
	id3, err := e.st.InsertAlert(ctx, store.Alert{Fingerprint: "fp3", RuleKind: "memory_high", Severity: "critical", Status: "firing",
		Tenant: "acme", Host: "srv-a", Value: &v, StartedAt: now, FiringAt: &now})
	if err != nil {
		t.Fatal(err)
	}
	inc, err := e.st.CreateIncident(ctx, id2, store.Incident{Tenant: "acme", Host: "srv-a", StartedAt: now})
	if err != nil || inc == 0 {
		t.Fatalf("incident %d: %v", inc, err)
	}
	if err := e.st.JoinIncident(ctx, id3, inc, "srv-a", now); err != nil {
		t.Fatal(err)
	}
	lr = viewer.expect("GET", "/api/v1/alerts", nil, 200)
	if !strings.Contains(string(lr.raw), `"incidentId":`+itoa(inc)) {
		t.Fatalf("incident missing: %s", lr.raw)
	}
	viewer.expect("POST", "/api/v1/incidents/"+itoa(inc)+"/ack", nil, 403)
	if r := a.expect("POST", "/api/v1/incidents/"+itoa(inc)+"/ack", nil, 200); r.body["acknowledged"] != 2.0 {
		t.Fatalf("%s", r.raw)
	}
	a.expect("POST", "/api/v1/incidents/"+itoa(inc)+"/ack", nil, 409)
	a.expect("POST", "/api/v1/incidents/999999/ack", nil, 404)
}

func TestChannelsSecretsAndTest(t *testing.T) {
	e := newEnv(t)
	a := e.adminClient()
	var got []notify.Message
	var gotAuth string
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		var m notify.Message
		_ = json.NewDecoder(r.Body).Decode(&m)
		got = append(got, m)
	}))
	defer hook.Close()

	channel := func(name, url, auth string) map[string]any {
		return map[string]any{"name": name, "type": "webhook", "enabled": true, "minSeverity": "warning", "locale": "en", "sendResolved": true,
			"config": map[string]any{"url": url}, "secret": map[string]any{"authorization": auth}}
	}
	// the URL is a secret (Slack, Teams and Discord carry the token in the path); a URL in the
	// config (API clients of older versions) is taken as the secret URL
	if r := a.call("POST", "/api/v1/notification-channels", channel("Ops", "ftp://x", "")); r.body["field"] != "secret.url" {
		t.Fatalf("%s", r.raw)
	}
	hookURL := hook.URL + "/services/T000/B000/url-token"
	r := a.expect("POST", "/api/v1/notification-channels", channel("Ops", hookURL, "Bearer top-secret"), 201)
	id := itoa(int64(r.body["id"].(float64)))
	if r.body["hasSecret"] != true || bytes.Contains(r.raw, []byte("top-secret")) || bytes.Contains(r.raw, []byte("url-token")) {
		t.Fatalf("secret must be write-only: %s", r.raw)
	}
	if r.body["config"].(map[string]any)["urlHint"] != notify.MaskURL(hook.URL) {
		t.Fatalf("masked URL missing: %s", r.raw)
	}
	if list := a.expect("GET", "/api/v1/notification-channels", nil, 200); bytes.Contains(list.raw, []byte("top-secret")) || bytes.Contains(list.raw, []byte("url-token")) {
		t.Fatalf("secret leaked in list: %s", list.raw)
	}
	stored, _ := e.st.Channel(context.Background(), int64(r.body["id"].(float64)))
	if bytes.Contains(stored.Config, []byte("url-token")) || bytes.Contains(stored.Secret, []byte("url-token")) {
		t.Fatalf("URL stored in plain text: %s", stored.Config)
	}
	// keeping the stored authorization for another URL is refused (re-targeting)
	other := channel("Ops", "https://attacker.example/x", "")
	if r := a.call("PUT", "/api/v1/notification-channels/"+id, other); r.status != 400 || r.body["error"] != "secret_required" || r.body["field"] != "secret.authorization" {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	// the same URL entered again, or no URL (keep), is fine
	a.expect("PUT", "/api/v1/notification-channels/"+id, channel("Ops", hookURL, ""), 200)
	a.expect("PUT", "/api/v1/notification-channels/"+id, channel("Ops", "", ""), 200)

	// escalation delay and on-call hours are validated and stored
	esc := channel("Ops", "", "")
	esc["escalateAfterMinutes"] = -5
	if r := a.call("PUT", "/api/v1/notification-channels/"+id, esc); r.body["field"] != "escalateAfterMinutes" {
		t.Fatalf("%s", r.raw)
	}
	esc["escalateAfterMinutes"] = 15
	esc["schedule"] = map[string]any{"days": []int{1, 8}, "from": "18:00", "to": "08:00"}
	if r := a.call("PUT", "/api/v1/notification-channels/"+id, esc); r.body["field"] != "schedule" {
		t.Fatalf("%s", r.raw)
	}
	esc["schedule"] = map[string]any{"days": []int{1, 2, 3, 4, 5}, "from": "18:00", "to": "08:00"}
	if r := a.expect("PUT", "/api/v1/notification-channels/"+id, esc, 200); !bytes.Contains(r.raw, []byte(`"escalateAfterMinutes":15,"schedule":{"days":[1,2,3,4,5],"from":"18:00","to":"08:00"}`)) {
		t.Fatalf("%s", r.raw)
	}

	// updating with an empty secret field keeps the stored one
	a.expect("PUT", "/api/v1/notification-channels/"+id, channel("Ops renamed", "", ""), 200)
	a.expect("POST", "/api/v1/notification-channels/"+id+"/test", nil, 200)
	if len(got) != 1 || got[0].Status != notify.StatusTest || gotAuth != "Bearer top-secret" || got[0].Title != "Test message from Ironwatch" {
		t.Fatalf("%+v auth=%q", got, gotAuth)
	}

	// failing delivery is reported with the reason and recorded on the channel
	hook.Close()
	if r := a.call("POST", "/api/v1/notification-channels/"+id+"/test", nil); r.status != 502 || r.body["error"] != "delivery_failed" {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	if cl := a.expect("GET", "/api/v1/notification-channels", nil, 200); !bytes.Contains(cl.raw, []byte(`"lastError":"webhook`)) {
		t.Fatalf("%s", cl.raw)
	}
	a.expect("DELETE", "/api/v1/notification-channels/"+id, nil, 204)
}

func TestNotificationSettings(t *testing.T) {
	e := newEnv(t)
	a := e.adminClient()
	r := a.expect("GET", "/api/v1/settings/notifications", nil, 200)
	if r.body["settings"].(map[string]any)["timezone"] != "Europe/Berlin" || r.body["bundledNtfy"] != true {
		t.Fatalf("%s", r.raw)
	}
	for field, body := range map[string]map[string]any{
		"baseUrl":       {"baseUrl": "ftp://x", "repeatMinutes": 0, "timezone": "UTC"},
		"repeatMinutes": {"baseUrl": "", "repeatMinutes": -1, "timezone": "UTC"},
		"timezone":      {"baseUrl": "", "repeatMinutes": 0, "timezone": "Mars/Base"},
	} {
		if r := a.call("PUT", "/api/v1/settings/notifications", body); r.body["field"] != field {
			t.Errorf("%s: %s", field, r.raw)
		}
	}
	r = a.expect("PUT", "/api/v1/settings/notifications", map[string]any{"baseUrl": "https://mon.example/", "repeatMinutes": 60, "timezone": "Europe/Vienna"}, 200)
	if r.body["settings"].(map[string]any)["baseUrl"] != "https://mon.example" {
		t.Fatalf("%s", r.raw)
	}
	cr := a.expect("POST", "/api/v1/settings/notifications/ntfy-app", nil, 200)
	if cr.body["username"] != "app" || cr.body["password"] != "ntfy-app-secret" || cr.body["topicPrefix"] != "ironwatch-" {
		t.Fatalf("%s", cr.raw)
	}
}

func TestInstallers(t *testing.T) {
	e := newEnv(t)
	req, _ := http.NewRequest("GET", e.ts.URL+"/install/linux.sh", nil)
	req.Header.Set("X-Forwarded-Host", "mon.example:8088")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	s := string(body)
	if res.StatusCode != 200 || !strings.Contains(s, `URL="http://mon.example:8088"`) || !strings.Contains(s, `WAZUH_MANAGER="mon.example"`) || strings.Contains(s, "@URL@") {
		t.Fatalf("%d\n%s", res.StatusCode, s[:300])
	}
	if !strings.Contains(s, `WAZUH="${IRONWATCH_WAZUH:-1}"`) {
		t.Fatal("wazuh must be on by default while the integration is enabled")
	}
	for _, f := range []string{"windows.ps1", "collector.sh", "watchdog.sh"} {
		r := e.client().expect("GET", "/install/"+f, nil, 200)
		if bytes.Contains(r.raw, []byte("@URL@")) || bytes.Contains(r.raw, []byte("@ALLOY_VERSION@")) {
			t.Fatalf("%s not rendered", f)
		}
	}
	e.client().expect("GET", "/install/../etc/passwd", nil, 404)
	e.client().expect("GET", "/install/evil.sh", nil, 404)
}

// collector.sh and watchdog.sh carry the SHA-256 of the binaries served next to them; a replaced binary gets
// a new sum, a missing one none (the script then does not install it).
func TestInstallerBinarySums(t *testing.T) {
	e := newEnv(t)
	dir := t.TempDir()
	e.srv.opt.RunnerDir = dir
	write := func(name, content string) string {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%x", sha256.Sum256([]byte(content)))
	}
	runner := write("ironwatch-runner-linux-amd64", "runner v1")
	watchdog := write("ironwatch-watchdog-linux-arm64", "watchdog")
	c := e.client()
	col := string(c.expect("GET", "/install/collector.sh", nil, 200).raw)
	if !strings.Contains(col, `RUNNER_SHA256_amd64="`+runner+`"`) || !strings.Contains(col, `RUNNER_SHA256_arm64=""`) {
		t.Fatalf("collector.sh: %s", col[:900])
	}
	wd := string(c.expect("GET", "/install/watchdog.sh", nil, 200).raw)
	if !strings.Contains(wd, `WATCHDOG_SHA256_arm64="`+watchdog+`"`) || !strings.Contains(wd, `WATCHDOG_SHA256_amd64=""`) {
		t.Fatalf("watchdog.sh: %s", wd[:900])
	}
	// the served binary is the one the sum belongs to
	if b := c.expect("GET", "/install/runner/amd64", nil, 200).raw; fmt.Sprintf("%x", sha256.Sum256(b)) != runner {
		t.Fatal("served runner does not match its sum")
	}
	// replaced on disk (an update of the image): the cached sum is recomputed
	runner2 := write("ironwatch-runner-linux-amd64", "runner v2, longer")
	col = string(c.expect("GET", "/install/collector.sh", nil, 200).raw)
	if !strings.Contains(col, `RUNNER_SHA256_amd64="`+runner2+`"`) {
		t.Fatal("sum not updated after the binary changed")
	}
}

// Installers and the UI warn when the public address is plain http:// and not private.
func TestInstallerPlainHTTPWarning(t *testing.T) {
	e := newEnv(t)
	get := func(host string) string {
		req, _ := http.NewRequest("GET", e.ts.URL+"/install/collector.sh", nil)
		req.Header.Set("X-Forwarded-Host", host)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return string(b)
	}
	if !strings.Contains(get("203.0.113.7:8080"), `if [[ "1" == 1 ]]`) {
		t.Error("no warning for a public address over http")
	}
	if !strings.Contains(get("192.168.1.7:8080"), `if [[ "0" == 1 ]]`) {
		t.Error("warning for a private address")
	}
}

func TestProfilesDevicesChecksValidation(t *testing.T) {
	e := newEnv(t)
	a := e.adminClient()
	tr := a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "acme", "name": "Acme"}, 201)
	tid := int64(tr.body["id"].(float64))

	// profiles: db modules need a connection string, log paths must be absolute
	prof := func(mods ...map[string]any) map[string]any {
		return map[string]any{"name": "DB-Server", "tenantId": tid, "os": "linux", "site": "", "hosts": []string{}, "enabled": true, "modules": mods}
	}
	if r := a.call("POST", "/api/v1/agent-profiles", prof(map[string]any{"type": "postgres"})); r.body["field"] != "modules.0.dsn" {
		t.Fatalf("%s", r.raw)
	}
	// Redis: a user needs a password; MongoDB: a mongodb:// connection string
	for typ, bad := range map[string]string{"redis": "redis://ironwatch@localhost:6379", "mongodb": "localhost:27017"} {
		if r := a.call("POST", "/api/v1/agent-profiles", prof(map[string]any{"type": typ, "secret": map[string]string{"dsn": bad}})); r.body["field"] != "modules.0.dsn" {
			t.Fatalf("%s %q: %s", typ, bad, r.raw)
		}
	}
	redis := prof(map[string]any{"type": "redis", "label": "cache", "secret": map[string]string{"dsn": "redis://ironwatch:pw@localhost:6379"}})
	redis["name"] = "Cache"
	a.expect("POST", "/api/v1/agent-profiles", redis, 200)
	if r := a.call("POST", "/api/v1/agent-profiles", prof(map[string]any{"type": "logfiles", "paths": []string{"relative/*.log"}})); r.body["field"] != "modules.0.paths" {
		t.Fatalf("%s", r.raw)
	}
	// host names are only unique within a tenant: a host list needs a tenant
	global := prof(map[string]any{"type": "logfiles", "paths": []string{"/var/log/x.log"}})
	global["tenantId"], global["hosts"] = nil, []string{"sql01"}
	if r := a.call("POST", "/api/v1/agent-profiles", global); r.status != 422 || r.body["field"] != "tenantId" {
		t.Fatalf("host list without tenant: %d %s", r.status, r.raw)
	}
	r := a.expect("POST", "/api/v1/agent-profiles", prof(
		map[string]any{"type": "postgres", "label": "erp-db", "secret": map[string]string{"dsn": "postgresql://mon:topsecret@localhost/postgres"}},
		map[string]any{"type": "logfiles", "paths": []string{"/opt/erp/logs/*.log"}},
	), 200)
	if bytes.Contains(r.raw, []byte("topsecret")) {
		t.Fatal("dsn must never be returned")
	}
	pid := itoa(int64(r.body["id"].(float64)))
	mods := r.body["modules"].([]any)
	m0 := mods[0].(map[string]any)
	if m0["hasSecret"] != true || len(m0["key"].(string)) != 12 {
		t.Fatalf("%s", r.raw)
	}
	// update without the dsn keeps it (same key)
	r = a.expect("PUT", "/api/v1/agent-profiles/"+pid, prof(map[string]any{"key": m0["key"], "type": "postgres", "label": "erp-db"}), 200)
	if r.body["modules"].([]any)[0].(map[string]any)["hasSecret"] != true {
		t.Fatalf("stored dsn lost: %s", r.raw)
	}

	// devices
	dev := func(version string, secret map[string]string, collector string) map[string]any {
		return map[string]any{"tenantId": tid, "name": "sw-core", "address": "10.0.0.2", "collector": collector, "site": "hq",
			"modules": "system,if_mib", "snmpVersion": version, "enabled": true, "secret": secret}
	}
	if r := a.call("POST", "/api/v1/devices", dev("2c", nil, "")); r.body["field"] != "secret.community" {
		t.Fatalf("%s", r.raw)
	}
	if r := a.call("POST", "/api/v1/devices", dev("3", map[string]string{"username": "mon", "privPassword": "x"}, "")); r.body["field"] != "secret.authPassword" {
		t.Fatalf("%s", r.raw)
	}
	if r := a.call("POST", "/api/v1/devices", dev("2c", map[string]string{"community": "c"}, "no-such-collector")); r.body["field"] != "collector" {
		t.Fatalf("%s", r.raw)
	}
	r = a.expect("POST", "/api/v1/devices", dev("2c", map[string]string{"community": "s3cret-community"}, ""), 200)
	if bytes.Contains(r.raw, []byte("s3cret-community")) || r.body["hasSecret"] != true {
		t.Fatalf("%s", r.raw)
	}
	a.expect("POST", "/api/v1/devices", dev("2c", map[string]string{"community": "c"}, ""), 422) // duplicate name

	// checks
	chk := func(typ, target string) map[string]any {
		return map[string]any{"tenantId": tid, "name": "website", "type": typ, "target": target, "collector": "", "enabled": true}
	}
	for typ, bad := range map[string]string{"http": "ftp://x", "tcp": "mail.example.com", "icmp": "a b"} {
		if r := a.call("POST", "/api/v1/checks", chk(typ, bad)); r.body["field"] != "target" {
			t.Errorf("%s %q: %s", typ, bad, r.raw)
		}
	}
	a.expect("POST", "/api/v1/checks", chk("http", "https://www.example.com"), 200)
	if l := a.expect("GET", "/api/v1/checks", nil, 200); len(l.body["checks"].([]any)) != 1 {
		t.Fatalf("%s", l.raw)
	}
}

func TestAgentConfigService(t *testing.T) {
	e := newEnv(t)
	a := e.adminClient()
	tr := a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "acme", "name": "Acme"}, 201)
	tid := int64(tr.body["id"].(float64))
	token := a.expect("POST", "/api/v1/agent-tokens", map[string]any{"tenantId": tid, "name": "hq"}, 201).body["token"].(string)
	collToken := a.expect("POST", "/api/v1/agent-tokens", map[string]any{"tenantId": tid, "name": "hq-collector", "kind": "collector"}, 201).body["token"].(string)
	a.expect("POST", "/api/v1/agent-profiles", map[string]any{"name": "Windows-DB", "tenantId": tid, "os": "windows", "enabled": true,
		"modules": []map[string]any{{"type": "mssql", "label": "sql01", "secret": map[string]string{"dsn": "sqlserver://mon:pw@localhost"}}, {"type": "iis"}}}, 200)
	a.expect("POST", "/api/v1/checks", map[string]any{"tenantId": tid, "name": "website", "type": "http", "target": "https://www.example.com", "enabled": true}, 200)

	type module struct {
		status  int
		Content string
		Hash    string
	}
	keys := map[string]string{} // agent ID → agent key, as the updaters keep it
	call := func(tok, id string, attrs map[string]string, _ string) (*module, error) {
		q := url.Values{"id": {id}}
		for k, v := range attrs {
			q.Set(k, v)
		}
		req, _ := http.NewRequest("GET", e.ts.URL+"/agent/module?"+q.Encode(), nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("X-Forwarded-Host", "mon.example:8088")
		key := keys[id]
		if key == "" {
			key = agentcfg.KeyRequest
		}
		req.Header.Set(agentcfg.KeyHeader, key)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			return nil, err
		}
		defer res.Body.Close()
		if k := res.Header.Get(agentcfg.KeyHeader); k != "" {
			keys[id] = k
		}
		body, _ := io.ReadAll(res.Body)
		m := &module{status: res.StatusCode, Content: string(body), Hash: strings.Trim(res.Header.Get("ETag"), `"`)}
		if res.StatusCode != 200 {
			return m, fmt.Errorf("HTTP %d: %s", res.StatusCode, body)
		}
		return m, nil
	}

	if m, _ := call("iw_000000000000000000000000000000000000000000000000", "srv-01", nil, ""); m.status != 401 {
		t.Fatalf("expected 401, got %d", m.status)
	}
	if m, _ := call(token, "bad id!", nil, ""); m.status != 400 {
		t.Fatalf("expected 400, got %d", m.status)
	}

	win, err := call(token, "SRV-WIN-01", map[string]string{"os": "windows", "site": "hq", "role": "server"}, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`declare "agent" {`, `url = "http://mon.example:8088/ingest/metrics"`, `bearer_token = "` + token + `"`, `"iis"`, `prometheus.exporter.mssql`, `host = "SRV-WIN-01"`, `site = "hq"`} {
		if !strings.Contains(win.Content, want) {
			t.Errorf("windows config misses %s", want)
		}
	}
	// unchanged config → same module (Alloy only reloads on change)
	again, err := call(token, "SRV-WIN-01", map[string]string{"os": "windows", "site": "hq"}, "")
	if err != nil || again.Hash != win.Hash || len(win.Hash) != 64 {
		t.Fatalf("hash must be stable: %v %s %s", err, again.Hash, win.Hash)
	}
	// the windows profile does not apply to linux servers
	lin, err := call(token, "srv-lin-01", map[string]string{"os": "linux"}, "")
	if err != nil || strings.Contains(lin.Content, "mssql") || !strings.Contains(lin.Content, "prometheus.exporter.unix") {
		t.Fatalf("%v\n%s", err, lin.Content)
	}
	// collectors get no server modules; the central check is not theirs
	coll, err := call(collToken, "collector-hq", map[string]string{"role": "collector", "site": "hq"}, "")
	if err != nil || strings.Contains(coll.Content, "www.example.com") || !strings.Contains(coll.Content, "loki.source.syslog") {
		t.Fatalf("%v\n%s", err, coll.Content)
	}
	// the central collector runs the check and writes internally without token
	central, err := call("central-secret", "central", map[string]string{"role": "collector"}, "")
	if err != nil || !strings.Contains(central.Content, `address = "https://www.example.com"`) || strings.Contains(central.Content, "bearer_token") {
		t.Fatalf("%v\n%s", err, central.Content)
	}

	al := a.expect("GET", "/api/v1/agents", nil, 200)
	agents := al.body["agents"].([]any)
	if len(agents) != 4 {
		t.Fatalf("%s", al.raw)
	}
	kinds := map[string]string{}
	for _, x := range agents {
		m := x.(map[string]any)
		kinds[m["agentId"].(string)] = m["kind"].(string) + "/" + m["os"].(string) + "/" + m["tenant"].(string)
	}
	if kinds["SRV-WIN-01"] != "server/windows/acme" || kinds["collector-hq"] != "collector/linux/acme" || kinds["central"] != "collector/linux/platform" {
		t.Fatalf("%v", kinds)
	}
	// a device can now be assigned to the registered site collector
	a.expect("POST", "/api/v1/devices", map[string]any{"tenantId": tid, "name": "sw-core", "address": "10.0.0.2", "collector": "collector-hq",
		"site": "hq", "modules": "system,if_mib", "snmpVersion": "2c", "enabled": true, "secret": map[string]string{"community": "public"}}, 200)
	coll, err = call(collToken, "collector-hq", map[string]string{"role": "collector", "site": "hq"}, "")
	if err != nil || !strings.Contains(coll.Content, `address = "10.0.0.2"`) {
		t.Fatalf("%v\n%+v", err, coll)
	}
}

func itoa(i int64) string { return strconv.FormatInt(i, 10) }

// Behind a reverse proxy under a path (X-Forwarded-Prefix from the gateway), cookies are scoped to
// that path and installers point agents to it.
func TestPathPrefix(t *testing.T) {
	e := newEnv(t)
	body := strings.NewReader(`{"username":"admin","password":"` + adminPW + `"}`)
	req, _ := http.NewRequest("POST", e.ts.URL+"/api/v1/auth/login", body)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-With", "ironwatch")
	req.Header.Set("X-Forwarded-Prefix", "/ironwatch")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	cookies := res.Cookies()
	if res.StatusCode != 200 || len(cookies) == 0 || cookies[0].Path != "/ironwatch/" {
		t.Fatalf("%d %+v", res.StatusCode, cookies)
	}

	req, _ = http.NewRequest("GET", e.ts.URL+"/install/linux.sh", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", "example.com")
	req.Header.Set("X-Forwarded-Prefix", "/ironwatch")
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	script, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if !strings.Contains(string(script), "https://example.com/ironwatch") {
		t.Fatalf("installer without prefix: %.300s", script)
	}
}
