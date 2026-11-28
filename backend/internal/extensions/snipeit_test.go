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

// Snipe-IT 8.8.4 REST API with responses recorded from a demo installation (db:seed, a few dates changed)
// queried with the token of a user who may only view assets, licenses and status labels.
// hardware_warranty.json was recorded with limit=8 instead of 500 to keep it small.
func TestSnipeITPackage(t *testing.T) {
	files := map[string]string{
		"/api/v1/version":                "version.json",
		"/api/v1/statuslabels":           "statuslabels.json",
		"/api/v1/hardware Deployed":      "hardware_deployed.json",
		"/api/v1/hardware RTD":           "hardware_rtd.json",
		"/api/v1/hardware":               "hardware_warranty.json",
		"/api/v1/hardware/audit/due":     "audit_due.json",
		"/api/v1/hardware/audit/overdue": "audit_overdue.json",
		"/api/v1/licenses":               "licenses.json",
		"/api/v1/licenses expires":       "licenses_expiring.json",
		"/api/v1/licenses inactive":      "licenses_inactive.json",
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") != "Bearer eyJ0eXAi.test" || r.Header.Get("Accept") != "application/json" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"Unauthorized or unauthenticated."}`))
			return
		}
		q := r.URL.Query()
		key := r.URL.Path
		switch {
		case q.Get("status") == "inactive":
			key += " inactive"
		case q.Get("status") != "":
			key += " " + q.Get("status")
		case q.Get("expires") == "true":
			key += " expires"
		}
		f, ok := files[key]
		if !ok {
			http.NotFound(w, r)
			return
		}
		data, err := os.ReadFile("testdata/snipe-it/" + f)
		if err != nil {
			t.Error(err)
		}
		_, _ = w.Write(data)
	}))
	defer srv.Close()
	d := loadPackage(t, "snipe-it.yaml")

	res := Poll(context.Background(), d, Values{"url": srv.URL, "api_token": "eyJ0eXAi.test", "skip_tls_verify": "true"})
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
		{"snipeit_info", []string{"version", "v8.8.4", "build", "26735"}, 1},
		{"snipeit_status_label_assets", []string{"status_label", "Ready to Deploy", "type", "deployable"}, 2508},
		{"snipeit_status_label_assets", []string{"status_label", "Archived", "type", "archived"}, 50},
		{"snipeit_status_label_assets", []string{"status_label", "Pending", "type", "pending"}, 50},
		{"snipeit_assets_deployed", nil, 400},
		{"snipeit_assets_ready_to_deploy", nil, 2108},
		{"snipeit_assets_audit_due", nil, 2},
		{"snipeit_assets_audit_overdue", nil, 78},
		{"snipeit_licenses", nil, 3},
		{"snipeit_license_seats", []string{"license", "Office"}, 20},
		{"snipeit_license_free_seats", []string{"license", "Office"}, 10},
		{"snipeit_license_expires_timestamp_seconds", []string{"license", "Acrobat", "license_id", "2"}, 1797292800},            // 2026-12-15
		{"snipeit_license_inactive_expires_timestamp_seconds", []string{"license", "InDesign"}, 1793491200},                     // 2026-11-01
		{"snipeit_asset_warranty_expires_timestamp_seconds", []string{"asset_tag", "9024615454", "name", "NB-001"}, 1796860800}, // 2026-12-10
		{"snipeit_asset_warranty_expires_timestamp_seconds", []string{"name", "NB-006"}, 1801612800},                            // 2027-02-03
	}
	for _, c := range checks {
		if s, ok := sampleBy(res, c.name, c.labels...); !ok || s.Value != c.want {
			t.Errorf("%s %v = %v (found %v), want %v", c.name, c.labels, s.Value, ok, c.want)
		}
	}
	count := func(name string) int {
		n := 0
		for _, s := range res.Samples {
			if s.Name == name {
				n++
			}
		}
		return n
	}
	// 7 status labels; licenses without expiry date and assets without warranty (null) give no series
	for name, want := range map[string]int{
		"snipeit_status_label_assets":                        7,
		"snipeit_license_seats":                              3,
		"snipeit_license_expires_timestamp_seconds":          1,
		"snipeit_license_inactive_expires_timestamp_seconds": 1,
		"snipeit_asset_warranty_expires_timestamp_seconds":   5,
	} {
		if got := count(name); got != want {
			t.Errorf("%d series of %s, want %d", got, name, want)
		}
	}

	// a wrong token: down with a clear message
	res = Poll(context.Background(), d, Values{"url": srv.URL, "api_token": "wrong", "skip_tls_verify": "true"})
	if res.Up || !strings.Contains(res.Requests[1].Error, "login refused") {
		t.Fatalf("wrong token: %+v", res.Requests)
	}
}
