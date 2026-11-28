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

// Mantis Bug Tracker 2.28.4: the login page and the REST API with a response recorded from a test instance
// (account with access level viewer).
func TestMantisBTPackage(t *testing.T) {
	const token = "ViewerTestToken00000000000000002"
	loginPage := "login_page.html"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		file, ctype := "", "application/json"
		switch r.URL.Path {
		case "/mantis/login_page.php":
			file, ctype = loginPage, "text/html; charset=utf-8"
		case "/mantis/api/rest/users/me":
			// MantisBT expects the bare token, without "Bearer"
			if r.Header.Get("Authorization") != token {
				w.Header().Set("Content-Type", ctype)
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"message":"API token not found","code":1000}`))
				return
			}
			file = "users_me.json"
		default:
			http.NotFound(w, r)
			return
		}
		data, err := os.ReadFile("testdata/mantisbt/" + file)
		if err != nil {
			t.Error(err)
		}
		w.Header().Set("Content-Type", ctype)
		_, _ = w.Write(data)
	}))
	defer srv.Close()
	d := loadPackage(t, "mantisbt.yaml")
	vals := Values{"url": srv.URL + "/mantis", "api_token": token}

	res := Poll(context.Background(), d, vals)
	if !res.Up {
		t.Fatalf("down: %+v", res.Requests)
	}
	for _, r := range res.Requests {
		if r.Error != "" || r.Warning != "" {
			t.Errorf("request %s: %s %s", r.ID, r.Error, r.Warning)
		}
	}
	for _, c := range []struct {
		name   string
		labels []string
	}{
		{"mantis_web_login_form", []string{"field", "username"}},
		{"mantis_account_info", []string{"user", "ironwatch", "access_level", "viewer"}},
	} {
		if s, ok := sampleBy(res, c.name, c.labels...); !ok || s.Value != 1 {
			t.Errorf("%s %v = %v (found %v), want 1", c.name, c.labels, s.Value, ok)
		}
	}

	// MantisBT answers an error (e.g. no database) with HTTP 200 and an error page: down
	loginPage = "error_page.html"
	res = Poll(context.Background(), d, vals)
	if res.Up || !strings.Contains(res.Requests[0].Error, "no match") {
		t.Fatalf("error page: %+v", res.Requests)
	}
	loginPage = "login_page.html"

	// a wrong token: down with a clear message
	vals["api_token"] = "wrong"
	res = Poll(context.Background(), d, vals)
	if res.Up || !strings.Contains(res.Requests[1].Error, "login refused") {
		t.Fatalf("wrong token: %+v", res.Requests)
	}
}

// TestLiveMantisBT polls a real MantisBT when IRONWATCH_LIVE_MANTIS is set to its address and
// IRONWATCH_LIVE_MANTIS_TOKEN to an API token.
func TestLiveMantisBT(t *testing.T) {
	addr := os.Getenv("IRONWATCH_LIVE_MANTIS")
	if addr == "" {
		t.Skip("IRONWATCH_LIVE_MANTIS not set")
	}
	res := Poll(context.Background(), loadPackage(t, "mantisbt.yaml"), Values{
		"url": addr, "api_token": os.Getenv("IRONWATCH_LIVE_MANTIS_TOKEN"),
	})
	for _, r := range res.Requests {
		t.Logf("request %s: HTTP %d, %d samples %s %s", r.ID, r.Status, r.Samples, r.Error, r.Warning)
	}
	for _, s := range res.Samples {
		t.Logf("%s %v %v", s.Name, s.Labels, s.Value)
	}
	if !res.Up {
		t.Fatal("down")
	}
}

func TestTimestampMetric(t *testing.T) {
	m := Metric{Name: "t", Timestamp: true}
	for raw, want := range map[string]float64{
		"2026-11-25T17:37:26+00:00": 1795628246,
		"2026-11-25T18:37:26+01:00": 1795628246,
		"2026-11-25T17:37:26.5Z":    1795628246.5,
		"2026-11-25T17:37:26+0000":  1795628246,
		"2026-11-25 17:37:26":       1795628246,
		"2026-11-25":                1795564800,
		"1795628246":                1795628246,
		" 2026-11-25T17:37:26Z\n":   1795628246,
	} {
		if v, err := toNumber(m, raw); err != nil || v != want {
			t.Errorf("%q = %v, %v; want %v", raw, v, err, want)
		}
	}
	if _, err := toNumber(m, "yesterday"); err == nil {
		t.Error("text accepted as a timestamp")
	}
	_, err := Parse([]byte(`
ironwatch: 1
id: demo
version: 1.0.0
name: Demo
device:
  class: service
  collect:
    requests:
      - {id: r, url: "http://x", format: json, metrics: [{name: a, value: x, timestamp: true, map: {a: 1}}]}
`))
	if err == nil || !strings.Contains(err.Error(), "timestamp") {
		t.Errorf("timestamp with map accepted: %v", err)
	}
}
