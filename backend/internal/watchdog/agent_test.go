// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package watchdog

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"ironwatch/internal/notify"
)

type fakeSender struct {
	mu   sync.Mutex
	msgs []notify.Message
}

func (f *fakeSender) Send(_ context.Context, m notify.Message) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.msgs = append(f.msgs, m)
	return nil
}

func (f *fakeSender) take() []notify.Message {
	f.mu.Lock()
	defer f.mu.Unlock()
	m := f.msgs
	f.msgs = nil
	return m
}

func TestAgentLifecycle(t *testing.T) {
	var mu sync.Mutex
	mode := "ok" // ok | engine | down
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer iww_test" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mu.Lock()
		m := mode
		mu.Unlock()
		switch {
		case m == "down":
			w.WriteHeader(http.StatusBadGateway)
		case r.URL.Path == "/watchdog/config":
			_ = json.NewEncoder(w).Encode(Config{Product: "Acme Monitor", Locale: "en", Timezone: "Europe/Berlin",
				IntervalSeconds: 30, FailAfter: 2, RepeatMinutes: 30, Channels: []Channel{{Name: "ops", Type: "webhook"}}})
		case m == "engine":
			_ = json.NewEncoder(w).Encode(Status{OK: false, Problems: []string{ProblemAlertEngine}, Database: true})
		default:
			_ = json.NewEncoder(w).Encode(Status{OK: true, Problems: []string{}, Database: true})
		}
	}))
	defer srv.Close()
	set := func(m string) { mu.Lock(); mode = m; mu.Unlock() }

	now := time.Date(2026, 11, 19, 10, 0, 0, 0, time.UTC)
	sender := &fakeSender{}
	state := filepath.Join(t.TempDir(), "state", "config.json")
	newAgent := func() *Agent {
		return &Agent{BaseURL: srv.URL, Token: func() (string, error) { return "iww_test", nil }, StateFile: state, Host: "wd1",
			HTTP: srv.Client(), Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return now },
			Build: func(Channel) (notify.Sender, error) { return sender, nil }}
	}
	a := newAgent()
	ctx := context.Background()
	tick := func(d time.Duration) { now = now.Add(d); a.Tick(ctx) }

	// first contact: configuration fetched, start message sent
	a.Tick(ctx)
	if m := sender.take(); len(m) != 1 || !strings.Contains(m[0].Title, "Watchdog for Acme Monitor active") || m[0].Status != notify.StatusTest {
		t.Fatalf("start: %+v", m)
	}
	if a.Interval() != 30*time.Second {
		t.Fatalf("interval %v", a.Interval())
	}

	// outage: one failure is tolerated, the second one alerts (failAfter 2)
	set("down")
	tick(30 * time.Second)
	if m := sender.take(); len(m) != 0 {
		t.Fatalf("alert after one failure: %+v", m)
	}
	tick(30 * time.Second)
	m := sender.take()
	if len(m) != 1 || m[0].Status != notify.StatusFiring || m[0].Title != "Acme Monitor unreachable" ||
		!strings.Contains(m[0].Body, "Cause: unreachable (HTTP 502)") || !strings.Contains(m[0].Body, "watchdog on wd1") {
		t.Fatalf("down: %+v", m)
	}
	if !strings.Contains(m[0].Body, "11:00") { // first failure 10:00:30 UTC shown in Europe/Berlin
		t.Fatalf("time zone not applied: %s", m[0].Body)
	}

	// no repetition before the reminder interval, then a reminder
	tick(10 * time.Minute)
	if m := sender.take(); len(m) != 0 {
		t.Fatalf("early reminder: %+v", m)
	}
	tick(20 * time.Minute)
	if m := sender.take(); len(m) != 1 || m[0].Title != "Acme Monitor still degraded" {
		t.Fatalf("reminder: %+v", m)
	}

	// the cause changes (server back, engine stuck) → immediate message with the new cause
	set("engine")
	tick(30 * time.Second)
	if m := sender.take(); len(m) != 1 || !strings.Contains(m[0].Body, "alert engine stuck") {
		t.Fatalf("changed cause: %+v", m)
	}

	// recovery with duration
	set("ok")
	tick(30 * time.Second)
	if m := sender.take(); len(m) != 1 || m[0].Status != notify.StatusResolved || !strings.Contains(m[0].Body, "outage: 32 min\n") {
		t.Fatalf("recovered: %+v", m)
	}

	// a restarted watchdog uses the cached configuration even while Ironwatch is down
	set("down")
	a = newAgent()
	tick(30 * time.Second)
	tick(30 * time.Second)
	if m := sender.take(); len(m) != 1 || m[0].Title != "Acme Monitor unreachable" {
		t.Fatalf("restart with cache: %+v", m)
	}
}

func TestAgentMaintenance(t *testing.T) {
	now := time.Date(2026, 11, 19, 10, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	down := false
	window := []Window{{Start: now.Add(time.Minute), End: now.Add(20 * time.Minute)}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		d := down
		mu.Unlock()
		switch {
		case d:
			w.WriteHeader(http.StatusBadGateway)
		case r.URL.Path == "/watchdog/config":
			_ = json.NewEncoder(w).Encode(Config{Product: "Acme Monitor", Locale: "en", IntervalSeconds: 30, FailAfter: 1,
				RepeatMinutes: 5, Channels: []Channel{{Name: "ops", Type: "webhook"}}})
		default:
			_ = json.NewEncoder(w).Encode(Status{OK: true, Problems: []string{}, Database: true, Maintenance: window})
		}
	}))
	defer srv.Close()
	sender := &fakeSender{}
	a := &Agent{BaseURL: srv.URL, Token: func() (string, error) { return "iww_test", nil }, Host: "wd1", HTTP: srv.Client(),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return now },
		Build: func(Channel) (notify.Sender, error) { return sender, nil }}
	ctx := context.Background()
	tick := func(d time.Duration) { now = now.Add(d); a.Tick(ctx) }

	a.Tick(ctx) // start message
	tick(30 * time.Second)
	sender.take()

	// Ironwatch is stopped for the planned maintenance: nothing is sent during the window
	mu.Lock()
	down = true
	mu.Unlock()
	for i := 0; i < 30; i++ {
		tick(30 * time.Second)
	}
	if m := sender.take(); len(m) != 0 {
		t.Fatalf("notified during maintenance: %+v", m)
	}
	// still down after the window ended → reported
	tick(5 * time.Minute)
	if m := sender.take(); len(m) != 1 || m[0].Title != "Acme Monitor unreachable" {
		t.Fatalf("after maintenance: %+v", m)
	}
}
