// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The client address comes only from the header the gateway overwrites; X-Forwarded-For is chosen
// by the client and must not influence login throttling or the audit log.
func TestClientIP(t *testing.T) {
	for _, c := range []struct {
		xff, gw, remote, want string
	}{
		{"", "", "192.0.2.10:5000", "192.0.2.10"},
		{"1.2.3.4", "", "192.0.2.10:5000", "192.0.2.10"},
		{"1.2.3.4", "203.0.113.7", "10.0.0.2:5000", "203.0.113.7"},
		{"", "2001:db8::1", "10.0.0.2:5000", "2001:db8::1"},
		{"", "::ffff:203.0.113.7", "10.0.0.2:5000", "203.0.113.7"},
		{"", "not-an-ip", "10.0.0.2:5000", "10.0.0.2"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.remote
		if c.xff != "" {
			r.Header.Set("X-Forwarded-For", c.xff)
		}
		if c.gw != "" {
			r.Header.Set(clientIPHeader, c.gw)
		}
		if got := clientIP(r); got != c.want {
			t.Errorf("%+v: got %q", c, got)
		}
	}
}

func rawLogin(t *testing.T, e *env, password string, header map[string]string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest("POST", e.ts.URL+"/api/v1/auth/login",
		strings.NewReader(`{"username":"admin","password":"`+password+`"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-With", "ironwatch")
	for k, v := range header {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	return res
}

// A new X-Forwarded-For value per request used to give unlimited password guesses.
func TestLoginThrottleIgnoresForwardedFor(t *testing.T) {
	e := newEnv(t)
	for i := 0; i < 10; i++ {
		rawLogin(t, e, "wrong-password", map[string]string{"X-Forwarded-For": "198.51.100." + itoa(int64(i))})
	}
	if res := rawLogin(t, e, adminPW, map[string]string{"X-Forwarded-For": "198.51.100.99"}); res.StatusCode != 429 {
		t.Fatalf("expected 429, got %d", res.StatusCode)
	}
}

// Guessing from many addresses is limited per user name.
func TestLoginThrottlePerAccount(t *testing.T) {
	e := newEnv(t)
	for i := 0; i < accountLoginLimit; i++ {
		ip := "198.51." + itoa(int64(i/200)) + "." + itoa(int64(i%200))
		if res := rawLogin(t, e, "wrong-password", map[string]string{clientIPHeader: ip}); res.StatusCode != 401 {
			t.Fatalf("attempt %d: %d", i, res.StatusCode)
		}
	}
	if res := rawLogin(t, e, adminPW, map[string]string{clientIPHeader: "203.0.113.200"}); res.StatusCode != 429 {
		t.Fatalf("expected 429 after %d failures from different addresses, got %d", accountLoginLimit, res.StatusCode)
	}
}

// Password spraying with a forged X-Forwarded-For (#82): the gateway trusts the proxy's header, so every
// request has a new client address, but the proxy (the immediate peer) is the same – limited per peer.
func TestLoginThrottlePerProxy(t *testing.T) {
	e := newEnv(t)
	proxy := map[string]string{peerIPHeader: "10.0.0.5"}
	for i := 0; i < peerLoginLimit; i++ {
		req, _ := http.NewRequest("POST", e.ts.URL+"/api/v1/auth/login",
			strings.NewReader(`{"username":"user`+itoa(int64(i))+`","password":"wrong-password"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Requested-With", "ironwatch")
		req.Header.Set(peerIPHeader, proxy[peerIPHeader])
		req.Header.Set(clientIPHeader, "198.51."+itoa(int64(i/200))+"."+itoa(int64(i%200)))
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 401 {
			t.Fatalf("attempt %d: %d", i, res.StatusCode)
		}
	}
	if res := rawLogin(t, e, adminPW, map[string]string{peerIPHeader: "10.0.0.5", clientIPHeader: "203.0.113.9"}); res.StatusCode != 429 {
		t.Fatalf("expected 429 through the proxy, got %d", res.StatusCode)
	}
	// another proxy, and clients connecting directly (peer = client), are not affected
	if res := rawLogin(t, e, adminPW, map[string]string{peerIPHeader: "10.0.0.6", clientIPHeader: "203.0.113.9"}); res.StatusCode != 200 {
		t.Fatalf("other proxy: %d", res.StatusCode)
	}
	if res := rawLogin(t, e, adminPW, map[string]string{peerIPHeader: "10.0.0.5", clientIPHeader: "10.0.0.5"}); res.StatusCode != 200 {
		t.Fatalf("direct client: %d", res.StatusCode)
	}
}

// Behind a TLS-terminating proxy the cookies are Secure even without IRONWATCH_COOKIE_SECURE.
func TestSecureCookieBehindHTTPSProxy(t *testing.T) {
	e := newEnv(t)
	for _, c := range []struct {
		proto  string
		secure bool
	}{{"", false}, {"https", true}} {
		h := map[string]string{}
		if c.proto != "" {
			h["X-Forwarded-Proto"] = c.proto
		}
		res := rawLogin(t, e, adminPW, h)
		var found bool
		for _, ck := range res.Cookies() {
			if ck.Name == sessionCookie {
				found = true
				if ck.Secure != c.secure {
					t.Errorf("proto %q: Secure=%v", c.proto, ck.Secure)
				}
			}
		}
		if res.StatusCode != 200 || !found {
			t.Fatalf("proto %q: %d, no session cookie", c.proto, res.StatusCode)
		}
	}
}
