// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

func serveFile(t *testing.T, w http.ResponseWriter, file string, status int) {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Error(err)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

// step-ca answers /health, /version and /provisioners without a login (shapes of the step-ca API).
func TestStepCAPackage(t *testing.T) {
	healthy := true
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/health":
			if !healthy {
				_, _ = w.Write([]byte(`{"status":"starting"}`))
				return
			}
			serveFile(t, w, "testdata/step-ca/health.json", http.StatusOK)
		case "/version":
			serveFile(t, w, "testdata/step-ca/version.json", http.StatusOK)
		case "/provisioners":
			if r.URL.RawQuery != "limit=100" {
				t.Errorf("provisioners query %q", r.URL.RawQuery)
			}
			serveFile(t, w, "testdata/step-ca/provisioners.json", http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	d := loadPackage(t, "step-ca.yaml")
	values := Values{"url": srv.URL, "skip_tls_verify": "true"}
	res := Poll(context.Background(), d, values)
	if !res.Up {
		t.Fatalf("down: %+v", res.Requests)
	}
	for _, r := range res.Requests {
		if r.Error != "" || r.Warning != "" {
			t.Errorf("request %s: %q %q", r.ID, r.Error, r.Warning)
		}
	}
	checks := []struct {
		name   string
		labels []string
		want   float64
	}{
		{"step_ca_healthy", nil, 1},
		{"step_ca_info", []string{"version", "0.28.4"}, 1},
		{"step_ca_provisioner_info", []string{"provisioner", "admin@example.com", "type", "JWK"}, 1},
		{"step_ca_provisioner_info", []string{"provisioner", "acme", "type", "ACME"}, 1},
	}
	for _, c := range checks {
		if s, ok := sampleBy(res, c.name, c.labels...); !ok || s.Value != c.want {
			t.Errorf("%s %v = %v (found %v), want %v", c.name, c.labels, s.Value, ok, c.want)
		}
	}
	healthy = false
	res = Poll(context.Background(), d, values)
	if s, ok := sampleBy(res, "step_ca_healthy"); !ok || s.Value != 0 {
		t.Errorf("unhealthy: %+v", s)
	}
	// the CA's own certificate is not trusted without the switch
	values["skip_tls_verify"] = "false"
	if res = Poll(context.Background(), d, values); res.Up {
		t.Error("certificate check expected to fail")
	}
}

// Guacamole: token from POST /api/tokens (form), sent in the header Guacamole-Token, session ended
// with DELETE /api/session; active connections as an object keyed by identifier.
func TestGuacamolePackage(t *testing.T) {
	const token = "0BDA2CED0580DEB052C34B596AB401993BFD66551FADEF06FC7144F1D6318EE8"
	var logins, logouts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("token") != "" {
			t.Error("the token must not travel in the URL")
		}
		switch r.URL.Path {
		case "/guacamole/api/tokens":
			logins.Add(1)
			_ = r.ParseForm()
			if r.Method != http.MethodPost || r.PostForm.Get("username") != "ironwatch" || r.PostForm.Get("password") != "s3cr&t pw" {
				serveFile(t, w, "testdata/guacamole/error_credentials.json", http.StatusForbidden)
				return
			}
			serveFile(t, w, "testdata/guacamole/tokens.json", http.StatusOK)
		case "/guacamole/api/session":
			if r.Method == http.MethodDelete && r.Header.Get("Guacamole-Token") == token {
				logouts.Add(1)
				w.WriteHeader(http.StatusNoContent)
				return
			}
			http.Error(w, "{}", http.StatusForbidden)
		case "/guacamole/api/session/data/postgresql/activeConnections":
			if r.Header.Get("Guacamole-Token") != token || r.Header.Get("Authorization") != "" {
				serveFile(t, w, "testdata/guacamole/error_permission.json", http.StatusForbidden)
				return
			}
			serveFile(t, w, "testdata/guacamole/active_connections.json", http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	d := loadPackage(t, "guacamole.yaml")
	values := Values{"url": srv.URL + "/guacamole", "username": "ironwatch", "password": "s3cr&t pw", "data_source": "postgresql"}
	res := Poll(context.Background(), d, values)
	if !res.Up {
		t.Fatalf("down: %+v", res.Requests)
	}
	for _, r := range res.Requests {
		if r.Error != "" || r.Warning != "" {
			t.Errorf("request %s: %q %q", r.ID, r.Error, r.Warning)
		}
	}
	if logins.Load() != 1 || logouts.Load() != 1 {
		t.Errorf("logins %d, logouts %d – want one each", logins.Load(), logouts.Load())
	}
	checks := []struct {
		name   string
		labels []string
		want   float64
	}{
		{"guacamole_active_connection", []string{"id", "c0a6b7ad-3a65-4d3e-9a0a-2f2b0fb3d6d1", "connection", "1", "username", "alice"}, 1},
		{"guacamole_active_connection", []string{"connection", "4", "username", "bob"}, 1},
		{"guacamole_active_connection_start_timestamp_seconds", []string{"username", "alice"}, 1764320400},
	}
	for _, c := range checks {
		if s, ok := sampleBy(res, c.name, c.labels...); !ok || s.Value != c.want {
			t.Errorf("%s %v = %v (found %v), want %v", c.name, c.labels, s.Value, ok, c.want)
		}
	}

	values["password"] = "wrong"
	res = Poll(context.Background(), d, values)
	if res.Up || !strings.Contains(res.Requests[0].Error, "login refused") {
		t.Errorf("wrong password: %+v", res.Requests)
	}
	if logouts.Load() != 1 {
		t.Error("no logout without a session")
	}
}
