// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Keycloak: health and user event metrics as in the Keycloak observability guides, token answer of the client
// credentials grant, realm and server info shaped after RealmRepresentation and ServerInfoRepresentation.
func TestKeycloakPackage(t *testing.T) {
	const secret, accessToken = "kc-test-secret", "eyJhbGciOiJSUzI1NiJ9.test.signature"
	ready, serverinfo := "ready.json", "serverinfo.json"
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/realms/example/protocol/openid-connect/token" {
			if r.Method != http.MethodPost || r.ParseForm() != nil || r.PostForm.Get("grant_type") != "client_credentials" ||
				r.PostForm.Get("client_id") != "ironwatch" || r.PostForm.Get("client_secret") != secret {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"unauthorized_client","error_description":"Invalid client or Invalid client credentials"}`))
				return
			}
			serveTestdata(t, w, "keycloak/token.json")
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+accessToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/admin/realms/example":
			serveTestdata(t, w, "keycloak/realm.json")
		case "/admin/serverinfo":
			serveTestdata(t, w, "keycloak/"+serverinfo)
		default:
			http.NotFound(w, r)
		}
	}))
	defer app.Close()
	// the management interface (port 9000) needs no credentials
	mgmt := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Errorf("credentials sent to the management interface: %s", r.URL)
		}
		switch r.URL.Path {
		case "/health/ready":
			w.Header().Set("Content-Type", "application/json")
			if ready != "ready.json" {
				w.WriteHeader(http.StatusServiceUnavailable)
			}
			serveTestdata(t, w, "keycloak/"+ready)
		case "/metrics":
			w.Header().Set("Content-Type", "text/plain; version=0.0.4")
			serveTestdata(t, w, "keycloak/metrics.txt")
		default:
			http.NotFound(w, r)
		}
	}))
	defer mgmt.Close()
	d := loadPackage(t, "keycloak.yaml")
	values := Values{"url": app.URL, "management_url": mgmt.URL, "realm": "example", "client_id": "ironwatch",
		"client_secret": secret, "skip_tls_verify": "false"}

	res := Poll(context.Background(), d, values)
	if !res.Up {
		t.Fatalf("down: %+v", res.Requests)
	}
	for _, r := range res.Requests {
		if r.Error != "" || r.Warning != "" {
			t.Errorf("request %s: %s %s", r.ID, r.Error, r.Warning)
		}
	}
	checks := []struct {
		name   string
		labels []string
		want   float64
	}{
		{"keycloak_ready", nil, 1},
		{"keycloak_health_check_up", []string{"check", "Keycloak database connections async health check"}, 1},
		{"keycloak_user_events_total", []string{"event", "login", "error", "invalid_user_credentials", "realm", "example", "client_id", "security-admin-console"}, 7},
		{"keycloak_user_events_total", []string{"event", "login", "error", ""}, 120},
		{"agroal_awaiting_count", []string{"datasource", "default"}, 0},
		{"jvm_memory_used_bytes", []string{"area", "heap", "id", "G1 Old Gen"}, 125829120},
		{"keycloak_realm_brute_force_protected", []string{"realm", "example"}, 0},
		{"keycloak_realm_events_enabled", []string{"realm", "example"}, 1},
		{"keycloak_realm_enabled", nil, 1},
		{"keycloak_version", []string{"version", "26.3.2"}, 1},
		{"keycloak_uptime_seconds", nil, 183845},
	}
	for _, c := range checks {
		if s, ok := sampleBy(res, c.name, c.labels...); !ok || s.Value != c.want {
			t.Errorf("%s %v = %v (found %v), want %v", c.name, c.labels, s.Value, ok, c.want)
		}
	}
	if _, ok := sampleBy(res, "http_server_requests_seconds_count"); ok {
		t.Error("metrics not filtered by include")
	}

	// a service account without access to the server info (Keycloak 26.4 and later outside the master realm)
	serverinfo = "serverinfo_restricted.json"
	res = Poll(context.Background(), d, values)
	if !res.Up {
		t.Fatalf("restricted server info: %+v", res.Requests)
	}
	if _, ok := sampleBy(res, "keycloak_version"); ok {
		t.Error("version without systemInfo")
	}
	for _, r := range res.Requests {
		if r.ID == "serverinfo" && (r.Error != "" || r.Warning != "") {
			t.Errorf("restricted server info: %s %s", r.Error, r.Warning)
		}
	}
	serverinfo = "serverinfo.json"

	// not ready (HTTP 503 with DOWN): down
	ready = "ready_down.json"
	if res = Poll(context.Background(), d, values); res.Up {
		t.Error("DOWN: up")
	}
	ready = "ready.json"

	// a wrong secret: the login fails with a clear message, the admin requests are not sent
	values["client_secret"] = "wrong"
	res = Poll(context.Background(), d, values)
	if res.Up || !strings.Contains(res.Requests[0].Error, "login refused") {
		t.Fatalf("wrong secret: %+v", res.Requests)
	}
}
