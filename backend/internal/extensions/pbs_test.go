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

// Proxmox Backup Server 4.x REST API with responses shaped as documented in the PBS API viewer.
func TestProxmoxBackupServerPackage(t *testing.T) {
	const token = "PBSAPIToken=ironwatch@pbs!monitoring:2d3f1c7a-1111-2222-3333-444455556666"
	files := map[string]string{
		"/api2/json/version":                           "version.json",
		"/api2/json/status/datastore-usage":            "datastore_usage.json",
		"/api2/json/admin/datastore/backup01/groups":   "groups.json",
		"/api2/json/nodes/localhost/tasks":             "tasks_failed.json",
		"/api2/json/admin/gc":                          "gc.json",
		"/api2/json/admin/verify":                      "verify.json",
		"/api2/json/admin/sync":                        "sync.json",
		"/api2/json/admin/prune":                       "prune.json",
		"/api2/json/nodes/localhost/certificates/info": "certificates_info.json",
	}
	var taskQuery string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != token {
			// PBS answers a wrong or unknown token with 401
			http.Error(w, `{"data":null}`, http.StatusUnauthorized)
			return
		}
		f, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/tasks") {
			taskQuery = r.URL.RawQuery
		}
		data, err := os.ReadFile("testdata/proxmox-backup-server/" + f)
		if err != nil {
			t.Error(err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(data)
	}))
	defer srv.Close()
	d := loadPackage(t, "proxmox-backup-server.yaml")
	values := Values{"url": srv.URL, "token_id": "ironwatch@pbs!monitoring", "token_secret": "2d3f1c7a-1111-2222-3333-444455556666",
		"datastore": "backup01", "skip_tls_verify": "true"}

	res := Poll(context.Background(), d, values)
	if !res.Up {
		t.Fatalf("down: %+v", res.Requests)
	}
	for _, r := range res.Requests {
		if r.Error != "" {
			t.Errorf("request %s: %s", r.ID, r.Error)
		}
		// a datastore PBS cannot open and a removable datastore that is not mounted have no sizes
		if r.Warning != "" && !(r.ID == "datastores" && strings.Contains(r.Warning, `"total" not found`)) {
			t.Errorf("request %s: warning %s", r.ID, r.Warning)
		}
	}
	if taskQuery != "typefilter=backup&errors=1&limit=100" {
		t.Errorf("task query %q", taskQuery)
	}
	checks := []struct {
		name   string
		labels []string
		want   float64
	}{
		{"pbs_info", []string{"version", "4.1", "release", "2"}, 1},
		{"pbs_datastore_total_bytes", []string{"datastore", "backup01"}, 7999376412672},
		{"pbs_datastore_used_bytes", []string{"datastore", "backup01"}, 5839544770560},
		{"pbs_datastore_available_bytes", []string{"datastore", "offsite"}, 2599115548672},
		{"pbs_datastore_estimated_full_timestamp_seconds", []string{"datastore", "backup01"}, 1803168000},
		{"pbs_datastore_estimated_full_timestamp_seconds", []string{"datastore", "offsite"}, 0},
		{"pbs_datastore_info", []string{"datastore", "backup01", "mount", "nonremovable", "error", ""}, 1},
		{"pbs_datastore_info", []string{"datastore", "usb-rotation", "mount", "notmounted", "error", ""}, 1},
		{"pbs_backup_group_last_timestamp_seconds", []string{"type", "ct", "id", "101"}, 1795589990},
		{"pbs_backup_group_snapshots", []string{"type", "host", "id", "fileserver"}, 30},
		{"pbs_backup_task_failed_timestamp_seconds", []string{"group", "backup01:ct/101", "status", "backup ended but finished flag is not set."}, 1795690391},
		{"pbs_backup_task_failed_timestamp_seconds", []string{"group", "backup01:vm/100", "status", "WARNINGS: 1"}, 1795604102},
		{"pbs_gc_info", []string{"datastore", "backup01", "state", "OK"}, 1},
		{"pbs_gc_next_run_timestamp_seconds", []string{"datastore", "offsite"}, 1796004000},
		{"pbs_verify_job_info", []string{"job_id", "v-3f9a1c2e-5b7d", "datastore", "backup01", "state", "verification failed - please check the log for details"}, 1},
		{"pbs_verify_job_next_run_timestamp_seconds", []string{"job_id", "v-8e21d0aa-41c3"}, 1796083200},
		{"pbs_sync_job_info", []string{"job_id", "s-offsite-pull", "remote", "pbs-dc2", "state", "OK"}, 1},
		{"pbs_prune_job_next_run_timestamp_seconds", []string{"job_id", "default-backup01", "datastore", "backup01"}, 1795906800},
		{"pbs_certificate_expires_timestamp_seconds", []string{"file", "proxy.pem"}, 1800576000},
	}
	for _, c := range checks {
		if s, ok := sampleBy(res, c.name, c.labels...); !ok || s.Value != c.want {
			t.Errorf("%s %v = %v (found %v), want %v", c.name, c.labels, s.Value, ok, c.want)
		}
	}
	// the broken datastore carries its error text for the alert, but no sizes
	if s, ok := sampleBy(res, "pbs_datastore_info", "datastore", "archive"); !ok || !strings.HasPrefix(s.Labels["error"], "unable to open chunk store") {
		t.Errorf("datastore error: %+v", s)
	}
	if _, ok := sampleBy(res, "pbs_datastore_total_bytes", "datastore", "archive"); ok {
		t.Error("a datastore with an error must not report a size")
	}

	// a wrong secret: the device counts as down with a clear message
	values["token_secret"] = "wrong"
	res = Poll(context.Background(), d, values)
	if res.Up || !strings.Contains(res.Requests[0].Error, "login refused") {
		t.Fatalf("wrong token: %+v", res.Requests)
	}
}
