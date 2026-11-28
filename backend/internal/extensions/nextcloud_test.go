// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Nextcloud: status.php and the serverinfo API shaped after the serverinfo app (ApiController, SystemStatistics,
// PhpStatistics with opcache_get_status and apcu_sma_info), once complete with apps and update, once a small
// installation without OPcache/APCu and with unknown free space.
func TestNextcloudPackage(t *testing.T) {
	const token, user, appPassword = "nc-serverinfo-token", "ironwatch", "app-password-12345"
	status, serverinfo := "status.json", "serverinfo.json"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/status.php":
			serveTestdata(t, w, "nextcloud/"+status)
		case "/ocs/v2.php/apps/serverinfo/api/v1/info":
			q := r.URL.Query()
			if q.Get("format") != "json" || q.Get("skipApps") != "false" || q.Get("skipUpdate") != "false" {
				t.Errorf("serverinfo query %q", r.URL.RawQuery)
			}
			if status == "status_maintenance.json" {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			// the token wins; an empty NC-Token falls back to the signed-in administrator
			u, p, basic := r.BasicAuth()
			if tok := r.Header.Get("NC-Token"); tok != token && (tok != "" || !basic || u != user || p != appPassword) {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"message":"Unauthorized"}`))
				return
			}
			serveTestdata(t, w, "nextcloud/"+serverinfo)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	d := loadPackage(t, "nextcloud.yaml")
	values := Values{"url": srv.URL, "token": token, "username": "", "password": "", "skip_tls_verify": "false"}

	type check struct {
		name   string
		labels []string
		want   float64
	}
	poll := func(variant string) Result {
		t.Helper()
		res := Poll(context.Background(), d, values)
		if !res.Up {
			t.Fatalf("%s down: %+v", variant, res.Requests)
		}
		return res
	}
	verify := func(variant string, res Result, checks []check) {
		t.Helper()
		for _, c := range checks {
			if s, ok := sampleBy(res, c.name, c.labels...); !ok || s.Value != c.want {
				t.Errorf("%s: %s %v = %v (found %v), want %v", variant, c.name, c.labels, s.Value, ok, c.want)
			}
		}
	}
	clean := func(variant string, res Result) {
		t.Helper()
		for _, r := range res.Requests {
			if r.Error != "" || r.Warning != "" {
				t.Errorf("%s request %s: %s %s", variant, r.ID, r.Error, r.Warning)
			}
		}
	}

	full := []check{
		{"nextcloud_info", []string{"version", "31.0.5", "product", "Nextcloud"}, 1},
		{"nextcloud_installed", nil, 1},
		{"nextcloud_maintenance", nil, 0},
		{"nextcloud_db_upgrade_needed", nil, 0},
		{"nextcloud_server_info", []string{"php", "8.3.14", "database", "mysql", "database_version", "10.11.11"}, 1},
		{"nextcloud_free_bytes", nil, 412316860416},
		{"nextcloud_memory_total_bytes", nil, 8048576 * 1024},
		{"nextcloud_memory_available_bytes", nil, 3145728 * 1024},
		{"nextcloud_cpu_load1", nil, 0.84},
		{"nextcloud_cpu_threads", nil, 4},
		{"nextcloud_apps_installed", nil, 58},
		{"nextcloud_app_updates_available", nil, 2},
		{"nextcloud_app_update_available", []string{"app", "calendar", "version", "5.3.1"}, 1},
		{"nextcloud_app_update_available", []string{"app", "deck", "version", "1.15.2"}, 1},
		{"nextcloud_update_available", []string{"version", "31.0.6"}, 1},
		{"nextcloud_update_check_timestamp_seconds", nil, 1795651200},
		{"nextcloud_users", nil, 42},
		{"nextcloud_users_disabled", nil, 3},
		{"nextcloud_files", nil, 1284567},
		{"nextcloud_shares_link_no_password", nil, 11},
		{"nextcloud_active_users_5m", nil, 4},
		{"nextcloud_active_users_1h", nil, 11},
		{"nextcloud_active_users_24h", nil, 29},
		{"nextcloud_database_size_bytes", nil, 2147483648},
		{"nextcloud_opcache_enabled", nil, 1},
		{"nextcloud_opcache_full", nil, 0},
		{"nextcloud_opcache_used_bytes", nil, 117440512},
		{"nextcloud_opcache_free_bytes", nil, 12582912},
		{"nextcloud_opcache_wasted_bytes", nil, 4194304},
		{"nextcloud_opcache_hit_ratio", nil, 99.99582},
		{"nextcloud_opcache_interned_strings_size_bytes", nil, 33554432},
		{"nextcloud_apcu_segments", nil, 1},
		{"nextcloud_apcu_segment_size_bytes", nil, 33554312},
		{"nextcloud_apcu_free_bytes", nil, 23068672},
	}
	res := poll("token")
	clean("token", res)
	verify("token", res, full)

	// app password of an administrator instead of the token
	values["token"], values["username"], values["password"] = "", user, appPassword
	res = poll("app password")
	clean("app password", res)
	verify("app password", res, full)

	// small installation: no OPcache/APCu, unknown free space, memory not available, no updates
	serverinfo = "serverinfo_minimal.json"
	res = poll("minimal")
	verify("minimal", res, []check{
		{"nextcloud_server_info", []string{"database", "pgsql"}, 1},
		{"nextcloud_users", nil, 5},
		{"nextcloud_app_updates_available", nil, 0},
		{"nextcloud_update_available", []string{"version", ""}, 0},
		{"nextcloud_database_size_bytes", nil, -1},
		{"nextcloud_active_users_24h", nil, 3},
	})
	for _, s := range res.Samples {
		switch s.Name {
		case "nextcloud_free_bytes", "nextcloud_cpu_load1", "nextcloud_app_update_available", "nextcloud_opcache_used_bytes", "nextcloud_apcu_free_bytes":
			t.Errorf("minimal: unexpected sample %s %v", s.Name, s.Labels)
		}
	}
	for _, r := range res.Requests {
		if r.Error != "" {
			t.Errorf("minimal request %s: %s", r.ID, r.Error)
		}
	}

	// wrong credentials: status.php keeps Nextcloud up, serverinfo fails as optional
	values["password"] = "wrong"
	res = poll("wrong password")
	for _, r := range res.Requests {
		if (r.Error != "") != (r.ID == "serverinfo") {
			t.Errorf("wrong password, request %s: %q", r.ID, r.Error)
		}
	}
	if _, ok := sampleBy(res, "nextcloud_users"); ok {
		t.Error("wrong password: users read")
	}

	// maintenance mode with a pending upgrade: status.php answers, serverinfo 503
	status, values["password"] = "status_maintenance.json", appPassword
	res = poll("maintenance")
	verify("maintenance", res, []check{
		{"nextcloud_maintenance", nil, 1},
		{"nextcloud_db_upgrade_needed", nil, 1},
		{"nextcloud_info", []string{"version", "31.0.6"}, 1},
	})
}
