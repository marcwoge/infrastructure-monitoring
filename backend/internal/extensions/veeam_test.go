// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

import (
	"context"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// Veeam Backup & Replication REST API. The answers are the examples of the official reference
// (helpcenter.veeam.com/references/vbr/13/rest, versions 1.1-rev0 to 1.3-rev2); job states, sessions,
// repositories and proxies have a few entries added so that every alert has a case: a failed and a
// disabled job, finished sessions of the jobs, an offline repository and an offline proxy.
func TestVeeamBackupPackage(t *testing.T) {
	apiVersion := "1.3-rev0" // the version the mock server speaks
	files := map[string]string{
		"/api/v1/jobs/states": "job_states.json",
		"/api/v1/sessions":    "sessions.json",
		"/api/v1/backupInfrastructure/repositories/states": "repository_states.json",
		"/api/v1/backupInfrastructure/proxies/states":      "proxy_states.json",
		"/api/v1/license":    "license.json",
		"/api/v1/serverInfo": "server_info.json",
	}
	read := func(f string) []byte {
		data, err := os.ReadFile("testdata/veeam-backup/" + f)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	var token string
	var logouts atomic.Int32
	var sessionQuery string
	var mu sync.Mutex // guards apiVersion, token and sessionQuery between test and handler
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("x-api-version") != apiVersion {
			http.Error(w, `{"errorCode":"BadRequest","message":"Unsupported API version"}`, http.StatusBadRequest)
			return
		}
		switch r.URL.Path {
		case "/api/oauth2/token":
			_ = r.ParseForm()
			if r.Method != http.MethodPost || r.PostForm.Get("grant_type") != "password" ||
				r.PostForm.Get("username") != `EXAMPLE\ironwatch` || r.PostForm.Get("password") != "s3cr&t pass" {
				http.Error(w, `{"error":"invalid_grant","error_description":"Invalid credentials"}`, http.StatusBadRequest)
				return
			}
			data := read("token.json")
			token = strings.SplitN(strings.SplitN(string(data), `"access_token": "`, 2)[1], `"`, 2)[0]
			_, _ = w.Write(data)
			return
		case "/api/oauth2/logout":
			if r.Method == http.MethodPost && token != "" && r.Header.Get("Authorization") == "Bearer "+token {
				logouts.Add(1)
			}
			_, _ = w.Write([]byte(`{}`))
			return
		}
		if token == "" || r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, `{"errorCode":"Unauthorized"}`, http.StatusUnauthorized)
			return
		}
		f, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if r.URL.Path == "/api/v1/sessions" {
			sessionQuery = r.URL.RawQuery
		}
		data := read(f)
		if apiVersion == "1.1-rev0" {
			// API 1.1 has no license and proxy states, and repositories without isOnline
			if strings.Contains(r.URL.Path, "license") || strings.Contains(r.URL.Path, "proxies") {
				http.NotFound(w, r)
				return
			}
			data = regexp.MustCompile(`\s*"isOnline": (true|false),`).ReplaceAll(data, nil)
		}
		_, _ = w.Write(data)
	}))
	defer srv.Close()
	d := loadPackage(t, "veeam-backup.yaml")
	values := Values{"url": srv.URL, "username": `EXAMPLE\ironwatch`, "password": "s3cr&t pass", "api_version": apiVersion, "skip_tls_verify": "true"}

	res := Poll(context.Background(), d, values)
	if !res.Up {
		t.Fatalf("down: %+v", res.Requests)
	}
	for _, r := range res.Requests {
		if r.Error != "" {
			t.Errorf("request %s: %s", r.ID, r.Error)
		}
		if r.Warning != "" {
			t.Errorf("request %s: warning %s", r.ID, r.Warning)
		}
	}
	if logouts.Load() != 1 {
		t.Errorf("%d logouts, want 1", logouts.Load())
	}
	mu.Lock()
	query := sessionQuery
	mu.Unlock()
	if query != "typeFilter=Job&stateFilter=Stopped&orderColumn=CreationTime&orderAsc=false&limit=500" {
		t.Errorf("session query %q", query)
	}
	checks := []struct {
		name   string
		labels []string
		want   float64
	}{
		{"veeam_server_info", []string{"version", "13.0.0.4883", "database", "PostgreSQL"}, 1},
		{"veeam_job_info", []string{"job_name", "PostgreSQL backup", "job_type", "VSphereBackup", "workload", "application", "repository", "Default Backup Repository"}, 1},
		{"veeam_job_last_result", []string{"job_name", "Linux backup job"}, 0},
		{"veeam_job_last_result", []string{"job_name", "PostgreSQL backup"}, -1},
		{"veeam_job_last_result", []string{"job_name", "Exchange Backup"}, 1},
		{"veeam_job_last_result", []string{"job_name", "Backup Job 1"}, 2},
		{"veeam_job_running", []string{"job_name", "PostgreSQL backup"}, 1},
		{"veeam_job_running", []string{"job_name", "Linux backup job"}, 0},
		{"veeam_job_disabled", []string{"job_name", "Old file share backup"}, 1},
		{"veeam_job_disabled", []string{"job_name", "Backup Job 1"}, 0},
		{"veeam_job_last_run_timestamp_seconds", []string{"job_name", "Linux backup job"}, 1753692279.694588},
		{"veeam_job_run_timestamp_seconds", []string{"job_name", "Linux backup job", "result", "Success"}, 1753692279.694588},
		{"veeam_job_run_timestamp_seconds", []string{"job_name", "Backup Job 1", "result", "Failed"}, 1701666814.983},
		{"veeam_job_next_run_timestamp_seconds", []string{"job_name", "Linux backup job"}, 1753894800},
		{"veeam_job_objects", []string{"job_name", "Backup Job 1"}, 3},
		{"veeam_job_session_end_timestamp_seconds", []string{"job_name", "Backup Job 1", "result", "Failed"}, 1701666900.617},
		{"veeam_job_session_end_timestamp_seconds", []string{"job_name", "Linux backup job", "result", "Success"}, 1753693843.512},
		{"veeam_job_session_end_timestamp_seconds", []string{"job_name", "Exchange Backup", "result", "Warning"}, 1676866802.13},
		{"veeam_repository_info", []string{"repository", "Backup Repository 1", "type", "WinLocal", "repo_host", "enterprise03.tech.local", "path", `C:\Backup Repository`}, 1},
		{"veeam_repository_capacity_bytes", []string{"repository", "Default Backup Repository"}, 99.4 * 1073741824},
		{"veeam_repository_free_bytes", []string{"repository", "Default Backup Repository"}, 16.4 * 1073741824},
		{"veeam_repository_backup_bytes", []string{"repository", "Backup Repository 1"}, 173.4 * 1073741824},
		{"veeam_repository_online", []string{"repository", "Backup Repository 1"}, 1},
		{"veeam_repository_online", []string{"repository", "Hardened Repository"}, 0},
		{"veeam_proxy_online", []string{"proxy", "VMware Backup Proxy", "type", "ViProxy"}, 1},
		{"veeam_proxy_online", []string{"proxy", "proxy02.tech.local", "proxy_host", "proxy02.tech.local"}, 0},
		{"veeam_proxy_disabled", []string{"proxy", "proxy02.tech.local"}, 0},
		{"veeam_proxy_outdated", []string{"proxy", "proxy02.tech.local"}, 1},
		{"veeam_license_info", []string{"status", "Valid", "type", "Subscription", "edition", "EnterprisePlus"}, 1},
		{"veeam_license_expires_timestamp_seconds", nil, 1735603200},
		{"veeam_license_instances_licensed", nil, 100},
		{"veeam_license_instances_used", nil, 2},
	}
	for _, c := range checks {
		// dates with fractions of a second are not exact in float64
		if s, ok := sampleBy(res, c.name, c.labels...); !ok || math.Abs(s.Value-c.want) > 1e-3 {
			t.Errorf("%s %v = %v (found %v), want %v", c.name, c.labels, s.Value, ok, c.want)
		}
	}
	// one series per session: two successful runs of the same job do not collide
	n := 0
	for _, s := range res.Samples {
		if s.Name == "veeam_job_session_end_timestamp_seconds" && s.Labels["job_name"] == "Backup Job 1" {
			n++
		}
	}
	if n != 3 {
		t.Errorf("%d sessions of Backup Job 1, want 3", n)
	}
	// the support contract without an end date (null) gives no value
	if _, ok := sampleBy(res, "veeam_license_support_expires_timestamp_seconds"); ok {
		t.Error("support expiry without a date")
	}
	// a job without a schedule has no next run
	if _, ok := sampleBy(res, "veeam_job_next_run_timestamp_seconds", "job_name", "Exchange Backup"); ok {
		t.Error("next run of a job without a schedule")
	}

	// a wrong password: the server is down, nothing else is asked, and there is no session to end
	values["password"] = "wrong"
	mu.Lock()
	token = ""
	mu.Unlock()
	res = Poll(context.Background(), d, values)
	if res.Up || res.Requests[0].ID != "login" || !strings.Contains(res.Requests[0].Error, "login rejected") {
		t.Fatalf("wrong password: %+v", res.Requests)
	}
	if logouts.Load() != 1 {
		t.Errorf("logout after a failed login")
	}

	// an API version the server does not support is refused at the login as well
	values["password"], values["api_version"] = "s3cr&t pass", "1.2-rev0"
	res = Poll(context.Background(), d, values)
	if res.Up || res.Requests[0].Status != http.StatusBadRequest {
		t.Fatalf("unsupported version: %+v", res.Requests)
	}

	// Veeam Backup & Replication 12.0/12.1 (API 1.1): repositories without online state give no warning,
	// license and proxies are missing without marking the server as down
	mu.Lock()
	apiVersion, token = "1.1-rev0", ""
	mu.Unlock()
	values["api_version"] = "1.1-rev0"
	res = Poll(context.Background(), d, values)
	if !res.Up {
		t.Fatalf("API 1.1: %+v", res.Requests)
	}
	for _, r := range res.Requests {
		if r.Warning != "" || (r.Error != "" && r.ID != "license" && r.ID != "proxies") {
			t.Errorf("API 1.1, request %s: %q %q", r.ID, r.Error, r.Warning)
		}
	}
	if _, ok := sampleBy(res, "veeam_repository_online"); ok {
		t.Error("API 1.1 has no online state")
	}
	if _, ok := sampleBy(res, "veeam_repository_free_bytes", "repository", "Backup Repository 1"); !ok {
		t.Error("API 1.1: repository sizes missing")
	}
}
