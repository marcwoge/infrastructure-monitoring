// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"testing"
	"time"
)

// TestVeeamJobAgeQuery runs the alert "backup too old" of the Veeam package against VictoriaMetrics
// (IRONWATCH_TEST_VICTORIAMETRICS_URL, e.g. http://127.0.0.1:8428; skipped without it) with three days of
// history: a job whose last success is older than the newest 500 sessions must still alert.
func TestVeeamJobAgeQuery(t *testing.T) {
	vm := os.Getenv("IRONWATCH_TEST_VICTORIAMETRICS_URL")
	if vm == "" {
		t.Skip("IRONWATCH_TEST_VICTORIAMETRICS_URL not set")
	}
	m, err := Parse(mustRead(t, "../../../extensions/veeam-backup.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	queries := map[string]string{}
	for _, a := range m.Device.Alerts {
		queries[a.ID] = a.Query
	}
	for _, f := range m.Device.Views.Facts {
		if f.Label.Get("en") == "Oldest last successful run" {
			queries["fact"] = f.Query
		}
	}

	b := make([]byte, 6)
	_, _ = rand.Read(b)
	tenant := "veeam-test-" + hex.EncodeToString(b)
	// VictoriaMetrics does not show the newest 30 seconds; evaluate a little in the past
	now := time.Now().Add(-2 * time.Minute).Truncate(time.Second)
	var body bytes.Buffer
	add := func(at time.Time, name string, value float64, labels map[string]string) {
		writeSample(&body, Sample{Name: name, Value: value, Labels: labels},
			map[string]string{"tenant": tenant, "site": "s", "host": "vbr", "os": "service", "extension": "veeam-backup", "job": "extension"})
		body.Truncate(body.Len() - 1)
		fmt.Fprintf(&body, " %d\n", at.UnixMilli())
	}
	ts := func(t time.Time) float64 { return float64(t.Unix()) }
	lastSuccess := now.Add(-72 * time.Hour)
	// polls every 5 minutes over three days
	for at := now.Add(-72 * time.Hour); !at.After(now); at = at.Add(5 * time.Minute) {
		// "Nightly SQL": succeeded 72 hours ago, has failed every hour since
		if at.Before(lastSuccess.Add(time.Hour)) {
			add(at, "veeam_job_last_result", 0, map[string]string{"job_name": "Nightly SQL"})
			add(at, "veeam_job_run_timestamp_seconds", ts(lastSuccess), map[string]string{"job_name": "Nightly SQL", "result": "Success"})
		} else {
			lastRun := at.Truncate(time.Hour)
			add(at, "veeam_job_last_result", 2, map[string]string{"job_name": "Nightly SQL"})
			add(at, "veeam_job_run_timestamp_seconds", ts(lastRun), map[string]string{"job_name": "Nightly SQL", "result": "Failed"})
		}
		add(at, "veeam_job_disabled", 0, map[string]string{"job_name": "Nightly SQL"})
		// "File server": succeeds every hour
		run := at.Add(-30 * time.Minute).Truncate(time.Hour)
		add(at, "veeam_job_last_result", 0, map[string]string{"job_name": "File server"})
		add(at, "veeam_job_run_timestamp_seconds", ts(run), map[string]string{"job_name": "File server", "result": "Success"})
		add(at, "veeam_job_disabled", 0, map[string]string{"job_name": "File server"})
		// "Old archive": disabled, last success long ago
		add(at, "veeam_job_last_result", 0, map[string]string{"job_name": "Old archive"})
		add(at, "veeam_job_run_timestamp_seconds", ts(now.Add(-10*24*time.Hour)), map[string]string{"job_name": "Old archive", "result": "Success"})
		add(at, "veeam_job_disabled", 1, map[string]string{"job_name": "Old archive"})
	}
	// the newest sessions as of now: only failed runs of "Nightly SQL" (its success has dropped out of the
	// list), the last run of "File server"
	for h := 1; h <= 20; h++ {
		start := now.Truncate(time.Hour).Add(-time.Duration(h) * time.Hour)
		add(now, "veeam_job_session_end_timestamp_seconds", ts(start.Add(10*time.Minute)),
			map[string]string{"job_name": "Nightly SQL", "result": "Failed", "session": fmt.Sprintf("s-%d", h)})
	}
	fileEnd := now.Add(-30 * time.Minute).Truncate(time.Hour).Add(20 * time.Minute)
	add(now, "veeam_job_session_end_timestamp_seconds", ts(fileEnd), map[string]string{"job_name": "File server", "result": "Success", "session": "f-1"})

	resp, err := http.Post(vm+"/api/v1/import/prometheus", "text/plain", &body)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		t.Fatalf("import: HTTP %d", resp.StatusCode)
	}
	if resp, err := http.Get(vm + "/internal/force_flush"); err == nil {
		resp.Body.Close()
	}

	query := func(q string) map[string]float64 {
		t.Helper()
		// facts are evaluated for one instance; scope them like the alert queries by tenant
		q = "(" + q + ")"
		var out map[string]float64
		for try := 0; try < 20; try++ {
			out = map[string]float64{}
			u := vm + "/api/v1/query?" + url.Values{"query": {q}, "time": {strconv.FormatInt(now.Unix(), 10)},
				"extra_label": {"tenant=" + tenant}}.Encode()
			resp, err := http.Get(u)
			if err != nil {
				t.Fatal(err)
			}
			var r struct {
				Status string
				Error  string
				Data   struct {
					Result []struct {
						Metric map[string]string
						Value  [2]any
					}
				}
			}
			err = json.NewDecoder(resp.Body).Decode(&r)
			resp.Body.Close()
			if err != nil || r.Status != "success" {
				t.Fatalf("query %s: %v %s", q, err, r.Error)
			}
			for _, x := range r.Data.Result {
				v, _ := strconv.ParseFloat(x.Value[1].(string), 64)
				out[x.Metric["job_name"]] = v
			}
			if len(out) > 0 {
				break
			}
			time.Sleep(500 * time.Millisecond) // the import becomes searchable shortly after
		}
		return out
	}

	got := query(queries["job_too_old"])
	if v, ok := got["Nightly SQL"]; !ok || v < 71.9 || v > 72.1 {
		t.Errorf("Nightly SQL: %v hours (found %v), want 72 – the alert must fire although the success is not among the sessions", v, ok)
	}
	if v := got["File server"]; v > 2 {
		t.Errorf("File server: %v hours", v)
	}
	if _, ok := got["Old archive"]; ok {
		t.Error("a disabled job must not alert")
	}
	if v := query(queries["fact"])[""]; v < 71.9*3600 || v > 72.1*3600 {
		t.Errorf("fact oldest last successful run = %v s, want 72 h", v)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
