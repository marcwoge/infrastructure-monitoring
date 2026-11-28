// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package alerting

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"ironwatch/internal/logquery"
	"ironwatch/internal/notify"
	"ironwatch/internal/store"
	"ironwatch/internal/upstream"
)

// logFake adds log queries to the fake source.
type logFake struct {
	*fakeSource
	mu      sync.Mutex
	hits    map[string]string // host → count
	queries []string
}

func (l *logFake) Logs(_ context.Context, q string, _, _ time.Time, _ int) ([]upstream.LogEntry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.queries = append(l.queries, q)
	if strings.Contains(q, "| stats by (tenant, host) count() hits") {
		var out []upstream.LogEntry
		for _, h := range []string{"srv-a", "srv-b"} {
			if n, ok := l.hits[h]; ok {
				out = append(out, upstream.LogEntry{"tenant": "acme", "host": h, "hits": n})
			}
		}
		return out, nil
	}
	return []upstream.LogEntry{{"_time": "2026-10-15T11:59:30.5Z", "source": "journal", "_msg": "Failed password for root\n from 10.0.0.9"}}, nil
}

func TestLogRuleAlerts(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	src := &logFake{fakeSource: f.src, hits: map[string]string{"srv-a": "7", "srv-b": "2"}}
	f.engine.src = src
	f.src.hosts = []upstream.Host{{Tenant: "acme", Site: "hq", Host: "srv-a", LastSeen: f.now}, {Tenant: "acme", Host: "srv-b", LastSeen: f.now}}
	id, err := f.st.CreateLogRule(ctx, store.LogRule{Name: "SSH", Filter: logquery.Filter{Text: `"failed password"`}, Threshold: 5, WindowMinutes: 10, Severity: "warning", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}

	f.eval()
	open := f.open()
	if len(open) != 1 || open[0].Host != "srv-a" || open[0].Site != "hq" || *open[0].Value != 7 || open[0].Subject != "SSH" {
		t.Fatalf("one alert for the system over the threshold: %+v", open)
	}
	m := f.all.take()
	if len(m) != 1 || m[0].Title != "[WARNUNG] srv-a: 7 Treffer für Logregel „SSH“" ||
		!strings.Contains(m[0].Body, "Letzte Treffer:\n11:59:30 UTC [journal] Failed password for root from 10.0.0.9") {
		t.Fatalf("notification: %+v", m)
	}
	// (the queries of the built-in web server rule run first)
	if q := src.queries[slices.IndexFunc(src.queries, func(q string) bool { return !strings.HasPrefix(q, WebAccessFilter) })]; !strings.HasPrefix(q, `i("failed password") | stats`) {
		t.Fatalf("query %q", q)
	}

	// still matching: stays firing with the current count, no new message
	src.hits["srv-a"] = "9"
	f.now = f.now.Add(time.Minute)
	f.eval()
	if open := f.open(); len(open) != 1 || *open[0].Value != 9 || len(f.all.take()) != 0 {
		t.Fatalf("%+v", open)
	}

	// below the threshold → resolved
	src.hits["srv-a"] = "3"
	f.now = f.now.Add(time.Minute)
	f.eval()
	if len(f.open()) != 0 {
		t.Fatal("resolved below the threshold")
	}
	if m := f.all.take(); len(m) != 1 || m[0].Status != notify.StatusResolved || strings.Contains(m[0].Body, "Letzte Treffer") {
		t.Fatalf("resolved: %+v", m)
	}

	// deleting the rule closes its alerts
	src.hits["srv-a"] = "8"
	f.eval()
	if len(f.open()) != 1 {
		t.Fatal("fires again")
	}
	if err := f.st.DeleteLogRule(ctx, id); err != nil {
		t.Fatal(err)
	}
	f.eval()
	if len(f.open()) != 0 {
		t.Fatal("alerts of a deleted rule must be closed")
	}
}
