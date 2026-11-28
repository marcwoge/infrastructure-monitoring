// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

import (
	"strings"
	"testing"
)

// Dates become Unix seconds; a null on the way to the value (no date at all) is skipped quietly.
func TestTimestampMetrics(t *testing.T) {
	body := []byte(`{"rows":[
		{"name":"a","expires":{"date":"2026-12-31","formatted":"31.12.2026"}},
		{"name":"b","expires":null},
		{"name":"c","expires":{"date":"2027-01-15 08:30:00"}},
		{"name":"d","expires":{"date":"2027-02-01T10:00:00+01:00"}},
		{"name":"e","expires":{"date":"1798675200"}},
		{"name":"f","expires":{"date":""}}
	]}`)
	r := &Request{Format: "json", Metrics: []Metric{
		{Name: "x_expires_timestamp_seconds", Each: "rows", Value: "expires.date", Timestamp: true, Labels: map[string]string{"name": "name", "shown": "expires.formatted"}},
	}}
	samples, err := extract(r, body)
	if err != nil {
		t.Fatalf("unexpected problems: %v", err)
	}
	got := map[string]float64{}
	for _, s := range samples {
		got[s.Labels["name"]] = s.Value
	}
	want := map[string]float64{"a": 1798675200, "c": 1800001800, "d": 1801472400, "e": 1798675200}
	if len(got) != len(want) {
		t.Errorf("samples %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %v, want %v", k, got[k], v)
		}
	}

	// a missing field is reported – unless the metric is optional
	missing := []byte(`{"rows":[{"name":"a","expires":{"date":"2026-12-31"}},{"name":"g","expires":{}}]}`)
	if got, err := extract(r, missing); len(got) != 1 || err == nil || !strings.Contains(err.Error(), `"expires.date" not found`) {
		t.Errorf("missing date: %v, %v", got, err)
	}
	r.Metrics[0].Optional = true
	if got, err := extract(r, missing); len(got) != 1 || err != nil {
		t.Errorf("missing optional date: %v, %v", got, err)
	}
	r.Metrics[0].Optional = false

	// a value that is no date is reported
	r.Metrics[0].Value = "name"
	if _, err := extract(r, body); err == nil || !strings.Contains(err.Error(), "not a date") {
		t.Errorf("expected a date error, got %v", err)
	}
}

func TestTimestampValidation(t *testing.T) {
	_, err := Parse([]byte(`
ironwatch: 1
id: demo
version: 1.0.0
name: Demo
device:
  class: service
  collect:
    requests:
      - {id: r, url: "http://x", format: json, metrics: [{name: x_a, value: a, timestamp: true, map: {"x": 1}}]}
`))
	if err == nil || !strings.Contains(err.Error(), "metrics[0].timestamp") {
		t.Fatalf("timestamp with map accepted: %v", err)
	}
}
