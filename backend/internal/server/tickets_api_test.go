// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"ironwatch/internal/store"
)

func TestTicketChannel(t *testing.T) {
	e := newEnv(t)
	a := e.adminClient()
	var mu sync.Mutex
	var calls []string
	zammad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") != "Token token=zammad-secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		calls = append(calls, r.Method+" "+r.URL.Path)
		_, _ = w.Write([]byte(`{"id":7,"number":"86007"}`))
	}))
	defer zammad.Close()

	channel := func(url, onResolve, token string) map[string]any {
		return map[string]any{"name": "Helpdesk", "type": "ticket", "enabled": true, "minSeverity": "warning", "locale": "en",
			"sendResolved": true, "digest": true,
			"config": map[string]any{"system": "zammad", "url": url, "onResolve": onResolve, "group": "Monitoring", "customer": "ops@example.org"},
			"secret": map[string]any{"token": token}}
	}
	if r := a.call("POST", "/api/v1/notification-channels", channel(zammad.URL, "close", "")); r.body["field"] != "secret.token" {
		t.Fatalf("%s", r.raw)
	}
	r := a.expect("POST", "/api/v1/notification-channels", channel(zammad.URL, "none", "zammad-secret"), 201)
	id := itoa(int64(r.body["id"].(float64)))
	if bytes.Contains(r.raw, []byte("zammad-secret")) || r.body["hasSecret"] != true {
		t.Fatalf("secret must be write-only: %s", r.raw)
	}
	// no daily summary; "resolved" follows what the channel does on the all-clear
	if r.body["digest"] != false || r.body["sendResolved"] != false {
		t.Fatalf("%s", r.raw)
	}
	if r := a.expect("PUT", "/api/v1/notification-channels/"+id, channel(zammad.URL, "close", ""), 200); r.body["sendResolved"] != true {
		t.Fatalf("%s", r.raw)
	}
	// the stored token never goes to another helpdesk
	if r := a.call("PUT", "/api/v1/notification-channels/"+id, channel("https://helpdesk.example.net", "close", "")); r.body["error"] != "secret_required" || r.body["field"] != "secret.token" {
		t.Fatalf("%s", r.raw)
	}

	// the test button opens a ticket and closes it at once
	a.expect("POST", "/api/v1/notification-channels/"+id+"/test", nil, 200)
	mu.Lock()
	got := strings.Join(calls, ", ")
	mu.Unlock()
	if got != "POST /api/v1/tickets, PUT /api/v1/tickets/7" {
		t.Fatalf("calls: %s", got)
	}

	// the watchdog cannot use a ticket channel
	if r := a.call("PUT", "/api/v1/settings/watchdog", map[string]any{"enabled": false, "intervalSeconds": 60, "failAfter": 3,
		"repeatMinutes": 60, "locale": "en", "channelIds": []int64{int64(r.body["id"].(float64))}}); r.body["field"] != "channelIds" {
		t.Fatalf("%s", r.raw)
	}

	// the ticket number appears at the alerts of the incident
	ctx := context.Background()
	now := time.Now()
	v := 99.0
	alertID, err := e.st.InsertAlert(ctx, store.Alert{Fingerprint: "fp", RuleKind: "cpu_high", Severity: "critical", Status: "firing",
		Tenant: "acme", Host: "srv-a", Value: &v, StartedAt: now, FiringAt: &now})
	if err != nil {
		t.Fatal(err)
	}
	inc, err := e.st.CreateIncident(ctx, alertID, store.Incident{Tenant: "acme", Host: "srv-a", StartedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	chID := int64(r.body["id"].(float64))
	if _, _, err := e.st.ClaimIncidentTicket(ctx, inc, chID, now, now.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetIncidentTicket(ctx, inc, chID, "7", "86007", now); err != nil {
		t.Fatal(err)
	}
	if lr := a.expect("GET", "/api/v1/alerts", nil, 200); !bytes.Contains(lr.raw, []byte(`"tickets":[{"incidentId":`)) || !bytes.Contains(lr.raw, []byte(`"channel":"Helpdesk","number":"86007"`)) {
		t.Fatalf("ticket missing: %s", lr.raw)
	}
}
