// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// fakeIdP is a minimal OpenID Connect provider for the tests.
type fakeIdP struct {
	t      *testing.T
	srv    *httptest.Server
	signer jose.Signer
	jwks   jose.JSONWebKeySet
	secret string

	mu    sync.Mutex
	next  map[string]any // claims for the next login
	info  map[string]any // extra userinfo claims
	codes map[string]idpCode
	// badNonce makes the token endpoint return an ID token with a wrong nonce
	badNonce bool
}

type idpCode struct {
	claims    map[string]any
	nonce     string
	challenge string
}

func newFakeIdP(t *testing.T) *fakeIdP {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: "k1"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIdP{t: t, signer: signer, secret: "idp-client-secret", codes: map[string]idpCode{},
		jwks: jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		u := f.srv.URL
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": u, "authorization_endpoint": u + "/auth", "token_endpoint": u + "/token",
			"jwks_uri": u + "/jwks", "userinfo_endpoint": u + "/userinfo",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(f.jwks) })
	mux.HandleFunc("POST /token", f.token)
	mux.HandleFunc("GET /userinfo", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.info == nil || r.Header.Get("Authorization") != "Bearer access-for-"+f.info["sub"].(string) {
			w.WriteHeader(401)
			return
		}
		_ = json.NewEncoder(w).Encode(f.info)
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

// authorize plays the identity provider's login page: it accepts the request and returns the callback URL.
func (f *fakeIdP) authorize(authURL string) (callback string) {
	u, err := url.Parse(authURL)
	if err != nil || !strings.HasPrefix(authURL, f.srv.URL+"/auth?") {
		f.t.Fatalf("auth url %q", authURL)
	}
	q := u.Query()
	if q.Get("client_id") != "ironwatch" || q.Get("code_challenge_method") != "S256" || !strings.Contains(q.Get("scope"), "openid") {
		f.t.Fatalf("auth request %v", q)
	}
	f.mu.Lock()
	code := randomString()
	f.codes[code] = idpCode{claims: f.next, nonce: q.Get("nonce"), challenge: q.Get("code_challenge")}
	f.mu.Unlock()
	return q.Get("redirect_uri") + "?" + url.Values{"code": {code}, "state": {q.Get("state")}}.Encode()
}

func (f *fakeIdP) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	id, sec, _ := r.BasicAuth()
	f.mu.Lock()
	c, ok := f.codes[r.PostForm.Get("code")]
	delete(f.codes, r.PostForm.Get("code"))
	bad := f.badNonce
	f.mu.Unlock()
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if !ok || id != "ironwatch" || sec != f.secret || base64.RawURLEncoding.EncodeToString(sum[:]) != c.challenge {
		w.WriteHeader(400)
		_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
		return
	}
	claims := map[string]any{"iss": f.srv.URL, "aud": "ironwatch", "exp": time.Now().Add(5 * time.Minute).Unix(), "iat": time.Now().Unix(), "nonce": c.nonce}
	if bad {
		claims["nonce"] = "other"
	}
	for k, v := range c.claims {
		claims[k] = v
	}
	payload, _ := json.Marshal(claims)
	obj, err := f.signer.Sign(payload)
	if err != nil {
		f.t.Fatal(err)
	}
	raw, _ := obj.CompactSerialize()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "access-for-" + claims["sub"].(string), "token_type": "Bearer", "expires_in": 300, "id_token": raw})
}

// ssoLogin runs the whole browser flow for client c; it returns the page the callback sends the browser to.
func (f *fakeIdP) ssoLogin(c *client, claims map[string]any) string {
	f.t.Helper()
	f.mu.Lock()
	f.next = claims
	f.mu.Unlock()
	noFollow := *c.http
	noFollow.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := noFollow.Get(c.e.ts.URL + "/api/v1/auth/oidc/start")
	if err != nil {
		f.t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusFound {
		f.t.Fatalf("start: %d", res.StatusCode)
	}
	cb := f.authorize(res.Header.Get("Location"))
	// the callback URL is registered with the identity provider; the test server stands in for it
	cb = strings.Replace(cb, "https://monitoring.example.com", c.e.ts.URL, 1)
	return callbackTarget(f.t, &noFollow, cb)
}

func callbackTarget(t *testing.T, hc *http.Client, cb string) string {
	t.Helper()
	res, err := hc.Get(cb)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	i := strings.Index(string(body), "url=")
	if res.StatusCode != 200 || i < 0 {
		t.Fatalf("callback: %d %s", res.StatusCode, body)
	}
	return strings.SplitN(string(body[i+4:]), `"`, 2)[0]
}

func TestOIDC(t *testing.T) {
	e := newEnv(t)
	a := e.adminClient()
	idp := newFakeIdP(t)
	a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "acme", "name": "Acme"}, 201)

	base := map[string]any{
		"enabled": true, "displayName": "Firmen-Login", "issuer": idp.srv.URL + "/", "clientId": "ironwatch",
		"redirectUrl": "https://monitoring.example.com/api/v1/auth/oidc/callback",
		"mappings":    []map[string]any{{"group": "ops-admins", "role": "admin"}, {"group": "acme-staff", "role": "viewer", "tenants": []string{"acme"}}},
	}
	with := func(k string, v any) map[string]any {
		m := map[string]any{}
		for kk, vv := range base {
			m[kk] = vv
		}
		m[k] = v
		return m
	}
	for field, body := range map[string]map[string]any{
		"issuer":      with("issuer", ""),
		"redirectUrl": with("redirectUrl", "https://monitoring.example.com/elsewhere"),
		"mappings":    with("mappings", []map[string]any{}),
	} {
		if r := a.call("PUT", "/api/v1/settings/oidc", body); r.body["field"] != field {
			t.Fatalf("%s: %s", field, r.raw)
		}
	}
	if r := a.call("PUT", "/api/v1/settings/oidc", with("mappings", []map[string]any{{"group": "x", "role": "viewer", "tenants": []string{"nope"}}})); r.body["field"] != "mappings" {
		t.Fatalf("unknown tenant: %s", r.raw)
	}
	r := a.expect("PUT", "/api/v1/settings/oidc", with("clientSecret", idp.secret), 200)
	if r.body["secretSet"] != true || r.body["issuer"] != idp.srv.URL || strings.Contains(string(r.raw), idp.secret) || strings.Contains(string(r.raw), "secretSealed") {
		t.Fatalf("settings: %s", r.raw)
	}
	// saving without clientSecret keeps it – but not for another issuer (it would receive the secret)
	if r := a.call("PUT", "/api/v1/settings/oidc", with("issuer", "https://attacker.example")); r.status != 400 || r.body["error"] != "secret_required" || r.body["field"] != "clientSecret" {
		t.Fatalf("new issuer kept the secret: %d %s", r.status, r.raw)
	}
	a.expect("PUT", "/api/v1/settings/oidc", base, 200)
	if r := a.expect("GET", "/api/v1/settings/oidc", nil, 200); r.body["secretSet"] != true {
		t.Fatalf("%s", r.raw)
	}
	if r := a.expect("POST", "/api/v1/settings/oidc/test", map[string]string{"issuer": idp.srv.URL}, 200); r.body["tokenEndpoint"] != idp.srv.URL+"/token" {
		t.Fatalf("%s", r.raw)
	}
	if r := a.call("POST", "/api/v1/settings/oidc/test", map[string]string{"issuer": idp.srv.URL + "/missing"}); r.body["error"] != "oidc_discovery" {
		t.Fatalf("%s", r.raw)
	}
	if r := e.client().expect("GET", "/api/v1/auth/oidc", nil, 200); r.body["enabled"] != true || r.body["displayName"] != "Firmen-Login" {
		t.Fatalf("%s", r.raw)
	}

	// first login: user created from the mapping
	c := e.client()
	if to := idp.ssoLogin(c, map[string]any{"sub": "u-anna", "preferred_username": "Anna@Example.com", "name": "Anna A.", "groups": []string{"acme-staff"}}); to != "/" {
		t.Fatalf("redirect %s", to)
	}
	me := c.expect("GET", "/api/v1/auth/me", nil, 200)
	if me.body["username"] != "anna@example.com" || me.body["role"] != "viewer" || me.body["source"] != "oidc" || me.body["displayName"] != "Anna A." {
		t.Fatalf("%s", me.raw)
	}
	if ts := me.body["tenants"].([]any); len(ts) != 1 || ts[0] != "acme" {
		t.Fatalf("tenants %v", ts)
	}
	annaID := me.body["id"].(float64)

	// next login with other groups: same account, role from the identity provider
	c2 := e.client()
	idp.ssoLogin(c2, map[string]any{"sub": "u-anna", "preferred_username": "anna@example.com", "groups": []string{"acme-staff", "ops-admins"}})
	if me := c2.expect("GET", "/api/v1/auth/me", nil, 200); me.body["id"] != annaID || me.body["role"] != "admin" || me.body["tenants"] != nil {
		t.Fatalf("%s", me.raw)
	}

	// groups only from the userinfo endpoint
	idp.mu.Lock()
	idp.info = map[string]any{"sub": "u-carl", "groups": []string{"acme-staff"}}
	idp.mu.Unlock()
	c3 := e.client()
	idp.ssoLogin(c3, map[string]any{"sub": "u-carl", "preferred_username": "carl"})
	if me := c3.expect("GET", "/api/v1/auth/me", nil, 200); me.body["role"] != "viewer" {
		t.Fatalf("userinfo groups: %s", me.raw)
	}

	// refused logins
	for reason, claims := range map[string]map[string]any{
		"no_access":      {"sub": "u-bob", "preferred_username": "bob", "groups": []string{"other"}},
		"account_exists": {"sub": "u-fake-admin", "preferred_username": "admin", "groups": []string{"ops-admins"}},
		"username":       {"sub": "u-noname", "preferred_username": "!", "groups": []string{"ops-admins"}},
	} {
		x := e.client()
		if to := idp.ssoLogin(x, claims); to != "/?sso_error="+reason {
			t.Fatalf("%s: %s", reason, to)
		}
		x.expect("GET", "/api/v1/auth/me", nil, 401)
	}
	idp.mu.Lock()
	idp.badNonce = true
	idp.mu.Unlock()
	if to := idp.ssoLogin(e.client(), map[string]any{"sub": "u-anna", "groups": []string{"ops-admins"}}); to != "/?sso_error=token" {
		t.Fatalf("nonce: %s", to)
	}
	idp.mu.Lock()
	idp.badNonce = false
	idp.mu.Unlock()

	// a callback without the flow cookie (or with a forged state) is refused
	x := e.client()
	idp.mu.Lock()
	idp.next = map[string]any{"sub": "u-anna", "groups": []string{"ops-admins"}}
	idp.mu.Unlock()
	cb := idp.authorize(idp.srv.URL + "/auth?" + url.Values{"client_id": {"ironwatch"}, "code_challenge_method": {"S256"}, "scope": {"openid"},
		"redirect_uri": {e.ts.URL + oidcCallback}, "state": {"forged"}, "nonce": {"n"}, "code_challenge": {"c"}}.Encode())
	if to := callbackTarget(t, x.http, cb); to != "/?sso_error=expired" {
		t.Fatalf("forged: %s", to)
	}

	// wrong client secret
	a.expect("PUT", "/api/v1/settings/oidc", with("clientSecret", "wrong"), 200)
	if to := idp.ssoLogin(e.client(), map[string]any{"sub": "u-anna", "groups": []string{"ops-admins"}}); to != "/?sso_error=token" {
		t.Fatalf("secret: %s", to)
	}
	a.expect("PUT", "/api/v1/settings/oidc", with("clientSecret", idp.secret), 200)

	// single sign-on accounts have no local password
	if r := e.client().login("anna@example.com", "!"); r.status != 401 {
		t.Fatalf("local login: %s", r.raw)
	}
	a.expect("POST", "/api/v1/users/"+itoa(int64(annaID))+"/reset-password", nil, 409)
	// disabled users cannot sign in, and with "*" everybody gets in
	a.expect("PATCH", "/api/v1/users/"+itoa(int64(annaID)), map[string]any{"disabled": true}, 200)
	if to := idp.ssoLogin(e.client(), map[string]any{"sub": "u-anna", "groups": []string{"ops-admins"}}); to != "/?sso_error=disabled_user" {
		t.Fatalf("disabled: %s", to)
	}
	a.expect("PUT", "/api/v1/settings/oidc", with("mappings", []map[string]any{{"group": "*", "role": "viewer"}}), 200)
	d := e.client()
	idp.ssoLogin(d, map[string]any{"sub": "u-dora", "preferred_username": "dora"})
	d.expect("GET", "/api/v1/hosts", nil, 200)

	// switched off: no button, no flow
	a.expect("PUT", "/api/v1/settings/oidc", with("enabled", false), 200)
	if r := e.client().expect("GET", "/api/v1/auth/oidc", nil, 200); r.body["enabled"] != false {
		t.Fatalf("%s", r.raw)
	}

	audit := a.expect("GET", "/api/v1/audit", nil, 200)
	for _, action := range []string{"settings.oidc_updated", "auth.oidc_failed", "user.created", "auth.login"} {
		if !containsAction(audit.body, action) {
			t.Fatalf("audit %s missing", action)
		}
	}
}

func TestMapOIDCRole(t *testing.T) {
	ms := []groupMapping{
		{Group: "a", Role: "viewer", Tenants: []string{"t1"}},
		{Group: "b", Role: "operator", Tenants: []string{"t2"}},
		{Group: "c", Role: "viewer", Tenants: nil},
	}
	// only the tenants of the winning role: viewer on t1 does not make an operator of t1
	if r, ts, ok := mapGroups(ms, []string{"a", "b"}); !ok || r != "operator" || len(ts) != 1 || ts[0] != "t2" {
		t.Fatal(r, ts, ok)
	}
	if r, ts, ok := mapGroups(ms, []string{"a", "c"}); !ok || r != "viewer" || ts != nil {
		t.Fatal(r, ts, ok)
	}
	if _, _, ok := mapGroups(ms, []string{"x"}); ok {
		t.Fatal("no match must be refused")
	}
	if got := claimStrings(`["x","y"]`); len(got) != 2 {
		t.Fatal(got)
	}
	if got := oidcUsername(map[string]any{"upn": "Max Müller@Firma.de"}, "upn"); got != "max-m-ller@firma.de" {
		t.Fatal(got)
	}
}
