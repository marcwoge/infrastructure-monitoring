// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Gitea and Forgejo: /api/healthz as served by gitea.com, version and runner list shaped after the API structs
// (Gitea 1.24 ActionRunnersResponse, Forgejo 15 list of ActionRunner), metrics as written by the [metrics] endpoint.
func TestGiteaPackage(t *testing.T) {
	const token, metricsToken = "gitea-admin-token", "gitea-metrics-token"
	health, version, runners := "healthz.json", "version.json", "runners.json"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		switch r.URL.Path {
		case "/api/healthz":
			w.Header().Set("Content-Type", "application/health+json")
			if health == "healthz_fail.json" {
				w.WriteHeader(http.StatusFailedDependency)
			}
			serveTestdata(t, w, "gitea/"+health)
		case "/api/v1/version":
			serveTestdata(t, w, "gitea/"+version)
		case "/api/v1/admin/actions/runners":
			if auth != "Bearer "+token {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			serveTestdata(t, w, "gitea/"+runners)
		case "/metrics":
			if auth != "Bearer "+metricsToken {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			serveTestdata(t, w, "gitea/metrics.txt")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	d := loadPackage(t, "gitea.yaml")
	values := Values{"url": srv.URL, "token": token, "metrics_token": metricsToken, "skip_tls_verify": "false"}

	type check struct {
		name   string
		labels []string
		want   float64
	}
	run := func(variant string, checks []check) {
		t.Helper()
		res := Poll(context.Background(), d, values)
		if !res.Up {
			t.Fatalf("%s down: %+v", variant, res.Requests)
		}
		for _, r := range res.Requests {
			if r.Error != "" || r.Warning != "" {
				t.Errorf("%s request %s: %s %s", variant, r.ID, r.Error, r.Warning)
			}
		}
		for _, c := range checks {
			if s, ok := sampleBy(res, c.name, c.labels...); !ok || s.Value != c.want {
				t.Errorf("%s: %s %v = %v (found %v), want %v", variant, c.name, c.labels, s.Value, ok, c.want)
			}
		}
		n := 0
		for _, s := range res.Samples {
			if s.Name == "gitea_runner_online" {
				n++
			}
		}
		if n != 3 {
			t.Errorf("%s: %d runners, want 3 (labels of a runner must not count)", variant, n)
		}
	}
	runnerChecks := []check{
		{"gitea_runner_online", []string{"runner_id", "1", "runner", "runner-1"}, 1},
		{"gitea_runner_online", []string{"runner_id", "4"}, 0},
		{"gitea_runner_offline", []string{"runner_id", "4", "runner", `arm \"builder\"`}, 1},
		{"gitea_runner_offline", []string{"runner_id", "2"}, 0},
		{"gitea_runner_busy", []string{"runner_id", "2", "runner", "runner-2"}, 1},
		{"gitea_runner_busy", []string{"runner_id", "1"}, 0},
	}
	run("gitea", append([]check{
		{"gitea_health_status", nil, 0},
		{"gitea_health_check_status", []string{"check", "database:ping"}, 0},
		{"gitea_health_check_status", []string{"check", "cache:ping"}, 0},
		{"gitea_version_info", []string{"version", "1.24.0"}, 1},
		{"gitea_users", nil, 35},
		{"gitea_repositories", nil, 87},
		{"gitea_issues_open", nil, 42},
	}, runnerChecks...))

	version, runners = "version_forgejo.json", "runners_forgejo.json"
	run("forgejo", append([]check{{"gitea_version_info", []string{"version", "11.0.1+gitea-1.22.0"}, 1}}, runnerChecks...))

	// a warning keeps the server up
	health = "healthz_warn.json"
	res := Poll(context.Background(), d, values)
	if s, ok := sampleBy(res, "gitea_health_check_status", "check", "cache:ping"); !res.Up || !ok || s.Value != 1 {
		t.Errorf("warn: up %v, cache check %v %v", res.Up, s.Value, ok)
	}
	// a failed check (HTTP 424) makes it count as down
	health = "healthz_fail.json"
	if res = Poll(context.Background(), d, values); res.Up {
		t.Error("failed health check: up")
	}

	// without tokens: health and version only, runners and metrics fail as optional
	health = "healthz.json"
	values["token"], values["metrics_token"] = "", ""
	res = Poll(context.Background(), d, values)
	if !res.Up {
		t.Fatalf("without token: %+v", res.Requests)
	}
	for _, r := range res.Requests {
		if (r.Error != "") != (r.ID == "runners" || r.ID == "metrics") {
			t.Errorf("without token, request %s: %q", r.ID, r.Error)
		}
	}
}
