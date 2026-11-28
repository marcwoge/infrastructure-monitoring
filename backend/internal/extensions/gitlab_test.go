// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// GitLab: responses shaped after the examples of the GitLab documentation (REST API version, runners, Sidekiq
// metrics, repository tags; health check /-/readiness?all=1).
func TestGitLabPackage(t *testing.T) {
	const token = "glpat-test-token"
	readiness := "readiness.json"
	files := map[string]string{
		"/api/v4/version":                  "version.json",
		"/api/v4/runners/all":              "runners_all.json",
		"/api/v4/sidekiq/compound_metrics": "sidekiq_compound_metrics.json",
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/-/readiness":
			// no token: the check is protected by the IP allowlist only
			if r.Header.Get("PRIVATE-TOKEN") != "" || r.URL.Query().Get("all") != "1" {
				t.Errorf("readiness request %s with token %q", r.URL, r.Header.Get("PRIVATE-TOKEN"))
			}
			if readiness != "readiness.json" {
				w.WriteHeader(http.StatusServiceUnavailable)
			}
			serveTestdata(t, w, "gitlab/"+readiness)
		default:
			f, ok := files[r.URL.Path]
			if !ok {
				http.NotFound(w, r)
				return
			}
			if r.Header.Get("PRIVATE-TOKEN") != token {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"message":"401 Unauthorized"}`))
				return
			}
			serveTestdata(t, w, "gitlab/"+f)
		}
	}))
	defer srv.Close()
	// the release list lives on gitlab.com: a server of its own, TLS checked, never the token
	releases := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.EscapedPath() != "/api/v4/projects/gitlab-org%2Fgitlab/repository/tags" || r.Header.Get("PRIVATE-TOKEN") != "" {
			t.Errorf("release request %s with token %q", r.URL, r.Header.Get("PRIVATE-TOKEN"))
		}
		w.Header().Set("Content-Type", "application/json")
		serveTestdata(t, w, "gitlab/tags.json")
	}))
	defer releases.Close()
	d := loadPackage(t, "gitlab.yaml")
	values := Values{"url": srv.URL, "token": token, "skip_tls_verify": "true",
		"releases_url": releases.URL + "/api/v4/projects/gitlab-org%2Fgitlab/repository/tags?order_by=version&sort=desc&per_page=50"}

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
		{"gitlab_ready", nil, 1},
		{"gitlab_version_info", []string{"version", "17.5.1-ee", "revision", "4e963fe0", "enterprise", "true", "kas_version", "17.5.1"}, 1},
		{"gitlab_version_major", []string{"major", "17", "minor", "5"}, 17},
		{"gitlab_version_minor", []string{"major", "17", "minor", "5"}, 5},
		{"gitlab_version_patch", []string{"major", "17", "minor", "5"}, 1},
		{"gitlab_release_patch", []string{"tag", "v17.5.2-ee", "major", "17", "minor", "5"}, 2},
		{"gitlab_release_minor", []string{"tag", "v17.6.0-ee", "major", "17", "minor", "6"}, 6},
		{"gitlab_release_major", []string{"tag", "v17.3.7-ee", "major", "17", "minor", "3"}, 17},
		{"gitlab_runner_info", []string{"runner_id", "1", "description", "shared-runner-1", "runner_type", "instance_type", "status", "online", "paused", "false"}, 1},
		{"gitlab_runner_online", []string{"runner_id", "1"}, 1},
		{"gitlab_runner_offline", []string{"runner_id", "1"}, 0},
		{"gitlab_runner_offline", []string{"runner_id", "3", "description", "docker-build-2", "paused", "false"}, 1},
		{"gitlab_runner_offline", []string{"runner_id", "5", "paused", "true"}, 1},
		{"gitlab_runner_offline", []string{"runner_id", "6"}, 0},
		{"gitlab_runner_stale", []string{"runner_id", "6", "description", "test-runner"}, 1},
		{"gitlab_sidekiq_queue_backlog", []string{"queue", "default"}, 12},
		{"gitlab_sidekiq_queue_latency_seconds", []string{"queue", "default"}, 3.5},
		{"gitlab_sidekiq_queue_latency_seconds", []string{"queue", "mailers"}, 0},
		{"gitlab_sidekiq_process_busy", []string{"hostname", "gitlab.example.com", "pid", "5649"}, 2},
		{"gitlab_sidekiq_process_concurrency", []string{"hostname", "gitlab.example.com"}, 20},
		{"gitlab_sidekiq_jobs_processed", nil, 2054},
		{"gitlab_sidekiq_jobs_failed", nil, 17},
		{"gitlab_sidekiq_jobs_enqueued", nil, 12},
		{"gitlab_sidekiq_jobs_dead", nil, 3},
	}
	for _, c := range checks {
		if s, ok := sampleBy(res, c.name, c.labels...); !ok || s.Value != c.want {
			t.Errorf("%s %v = %v (found %v), want %v", c.name, c.labels, s.Value, ok, c.want)
		}
	}
	// one version from the version answer (not the KAS version), release candidates are skipped
	count := map[string]int{}
	for _, s := range res.Samples {
		count[s.Name]++
		if strings.HasPrefix(s.Name, "gitlab_release_") && strings.Contains(s.Labels["tag"], "rc") {
			t.Errorf("release candidate %v", s.Labels)
		}
	}
	if count["gitlab_version_patch"] != 1 || count["gitlab_release_patch"] != 7 {
		t.Errorf("version samples %d, release samples %d; want 1 and 7", count["gitlab_version_patch"], count["gitlab_release_patch"])
	}

	// a failing readiness check (HTTP 503) makes GitLab count as down
	readiness = "readiness_failed.json"
	if res = Poll(context.Background(), d, values); res.Up {
		t.Errorf("failed readiness: up")
	}
	readiness = "readiness.json"

	// without an update check only the optional release request fails
	values["releases_url"] = ""
	res = Poll(context.Background(), d, values)
	if !res.Up {
		t.Fatalf("without releases: %+v", res.Requests)
	}
	for _, r := range res.Requests {
		if (r.Error != "") != (r.ID == "releases") {
			t.Errorf("without releases, request %s: %q", r.ID, r.Error)
		}
	}

	// a wrong token: down with a clear message
	values["token"] = "wrong"
	res = Poll(context.Background(), d, values)
	if res.Up || !strings.Contains(res.Requests[1].Error, "login refused") {
		t.Fatalf("wrong token: %+v", res.Requests)
	}
}

// serveTestdata writes a file from testdata.
func serveTestdata(t *testing.T, w http.ResponseWriter, name string) {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Error(err)
	}
	_, _ = w.Write(data)
}
