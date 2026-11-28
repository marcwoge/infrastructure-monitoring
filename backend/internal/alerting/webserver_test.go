// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package alerting

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"ironwatch/internal/notify"
	"ironwatch/internal/store"
	"ironwatch/internal/upstream"
)

// webFake answers the access log statistics of the web server rule.
type webFake struct {
	*fakeSource
	mu      sync.Mutex
	rows    []upstream.LogEntry
	queries []string
}

func (w *webFake) Logs(_ context.Context, q string, start, end time.Time, _ int) ([]upstream.LogEntry, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.queries = append(w.queries, q)
	if end.Sub(start) != WebErrorsWindow {
		return nil, nil
	}
	return w.rows, nil
}

func TestWebErrors(t *testing.T) {
	src := &webFake{fakeSource: &fakeSource{}, rows: []upstream.LogEntry{
		{"tenant": "acme", "host": "web1", "requests": "200", "errors": "50"}, // 25 %
		{"tenant": "acme", "host": "web2", "requests": "200", "errors": "10"}, // 5 %
		{"tenant": "acme", "host": "quiet", "requests": "5", "errors": "5"},   // too few requests
	}}
	hosts := []store.HostRecord{{Tenant: "acme", Site: "hq", Host: "WEB1"}}
	now := time.Now()
	v, err := violations(context.Background(), src, store.Rule{Kind: KindWebErrors, Threshold: 10}, hosts, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(v) != 1 || v[0].Host != "web1" || v[0].Site != "hq" || v[0].Value != 25 || v[0].Subject != "" {
		t.Fatalf("%+v", v)
	}
	if q := src.queries[0]; !strings.HasPrefix(q, WebAccessFilter) || !strings.Contains(q, `count() if (status:~"^5") errors`) {
		t.Error(q)
	}
	if Unit(KindWebErrors) != "%" {
		t.Error("threshold in percent")
	}
	value, threshold := 25.0, 10.0
	m := Render("de", store.Alert{RuleKind: KindWebErrors, Severity: "warning", Tenant: "acme", Host: "web1", Value: &value, Threshold: &threshold,
		StartedAt: now}, notify.StatusFiring, "Ironwatch", "", time.UTC, now)
	if !strings.Contains(m.Title, "web1: 25 % der Webserver-Anfragen enden mit Serverfehler (5xx)") {
		t.Error(m.Title)
	}
	// no log source: nothing to judge
	if v, err := violations(context.Background(), &fakeSource{}, store.Rule{Kind: KindWebErrors, Threshold: 10}, nil, now); err != nil || len(v) != 0 {
		t.Error(v, err)
	}
}
