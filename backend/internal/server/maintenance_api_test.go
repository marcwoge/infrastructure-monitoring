// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"context"
	"testing"
	"time"

	"ironwatch/internal/store"
)

func TestMaintenanceAPI(t *testing.T) {
	e := newEnv(t)
	a := e.adminClient()
	ctx := context.Background()
	a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "acme", "name": "Acme"}, 201)
	a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "other", "name": "Other"}, 201)
	now := time.Now()
	for _, h := range []store.HostRecord{{Tenant: "acme", Site: "hq", Host: "srv-a", LastSeen: now}, {Tenant: "acme", Site: "lab", Host: "srv-b", LastSeen: now}} {
		if err := e.st.UpsertHost(ctx, h); err != nil {
			t.Fatal(err)
		}
	}

	// validation
	for field, body := range map[string]map[string]any{
		"reason":   {"tenant": "acme", "durationMinutes": 60},
		"endsAt":   {"tenant": "acme", "reason": "x"},
		"host":     {"tenant": "acme", "site": "hq", "host": "srv-a", "reason": "x", "durationMinutes": 60},
		"tenant":   {"site": "hq", "reason": "x", "durationMinutes": 60},
		"startsAt": {"tenant": "acme", "reason": "x", "startsAt": now.Add(400 * 24 * time.Hour), "durationMinutes": 60},
	} {
		if r := a.call("POST", "/api/v1/maintenance", body); r.status != 422 || r.body["field"] != field {
			t.Fatalf("%s: %d %s", field, r.status, r.raw)
		}
	}
	if r := a.call("POST", "/api/v1/maintenance", map[string]any{"tenant": "acme", "reason": "x", "durationMinutes": 32 * 24 * 60}); r.body["field"] != "endsAt" {
		t.Fatalf("too long: %s", r.raw)
	}

	// an active window for one site and a planned one for everything
	act := a.expect("POST", "/api/v1/maintenance", map[string]any{"tenant": "acme", "site": "hq", "reason": "Patch day", "durationMinutes": 60}, 201)
	if act.body["state"] != "active" || act.body["createdBy"] != "admin" {
		t.Fatalf("%s", act.raw)
	}
	planned := a.expect("POST", "/api/v1/maintenance", map[string]any{"reason": "Upgrade", "startsAt": now.Add(24 * time.Hour), "endsAt": now.Add(26 * time.Hour)}, 201)
	if planned.body["state"] != "planned" || planned.body["tenant"] != "" {
		t.Fatalf("%s", planned.raw)
	}

	hosts := a.expect("GET", "/api/v1/hosts", nil, 200).body["hosts"].([]any)
	for _, h := range hosts {
		m := h.(map[string]any)
		if want := m["site"] == "hq"; m["maintenance"] != want {
			t.Fatalf("host maintenance flag: %v", m)
		}
	}

	// a user restricted to "other" sees only global windows and cannot silence everything or acme
	r := a.expect("POST", "/api/v1/users", map[string]any{"username": "op", "role": "operator", "tenants": []string{"other"}}, 201)
	op := e.client()
	op.expect("POST", "/api/v1/auth/login", map[string]string{"username": "op", "password": r.body["temporaryPassword"].(string)}, 200)
	op.expect("POST", "/api/v1/auth/password", map[string]string{"currentPassword": r.body["temporaryPassword"].(string), "newPassword": "operator-own-password"}, 200)
	if list := op.expect("GET", "/api/v1/maintenance", nil, 200).body["windows"].([]any); len(list) != 1 || list[0].(map[string]any)["reason"] != "Upgrade" {
		t.Fatalf("scope: %v", list)
	}
	if r := op.call("POST", "/api/v1/maintenance", map[string]any{"reason": "x", "durationMinutes": 10}); r.body["field"] != "tenant" {
		t.Fatalf("global by restricted user: %s", r.raw)
	}
	if r := op.call("POST", "/api/v1/maintenance", map[string]any{"tenant": "acme", "reason": "x", "durationMinutes": 10}); r.body["field"] != "tenant" {
		t.Fatalf("foreign tenant: %s", r.raw)
	}
	op.expect("DELETE", "/api/v1/maintenance/"+itoa(int64(act.body["id"].(float64))), nil, 404)
	op.expect("DELETE", "/api/v1/maintenance/"+itoa(int64(planned.body["id"].(float64))), nil, 404) // global: only unrestricted users
	op.expect("POST", "/api/v1/maintenance", map[string]any{"tenant": "other", "reason": "own", "durationMinutes": 10}, 201)

	// viewers may look, not change
	r = a.expect("POST", "/api/v1/users", map[string]any{"username": "view", "role": "viewer"}, 201)
	v := e.client()
	v.expect("POST", "/api/v1/auth/login", map[string]string{"username": "view", "password": r.body["temporaryPassword"].(string)}, 200)
	v.expect("POST", "/api/v1/auth/password", map[string]string{"currentPassword": r.body["temporaryPassword"].(string), "newPassword": "viewer-own-password"}, 200)
	v.expect("GET", "/api/v1/maintenance", nil, 200)
	v.expect("POST", "/api/v1/maintenance", map[string]any{"tenant": "acme", "reason": "x", "durationMinutes": 10}, 403)

	// ending an active window keeps it as history, deleting a planned one removes it
	a.expect("DELETE", "/api/v1/maintenance/"+itoa(int64(act.body["id"].(float64))), nil, 204)
	a.expect("DELETE", "/api/v1/maintenance/"+itoa(int64(planned.body["id"].(float64))), nil, 204)
	a.expect("DELETE", "/api/v1/maintenance/"+itoa(int64(act.body["id"].(float64))), nil, 409)
	states := map[string]string{}
	for _, w := range a.expect("GET", "/api/v1/maintenance", nil, 200).body["windows"].([]any) {
		m := w.(map[string]any)
		states[m["reason"].(string)] = m["state"].(string)
	}
	if states["Patch day"] != "ended" || states["Upgrade"] != "" || states["own"] != "active" {
		t.Fatalf("states: %v", states)
	}

	audit := a.expect("GET", "/api/v1/audit", nil, 200)
	for _, action := range []string{"maintenance.created", "maintenance.ended", "maintenance.deleted"} {
		if !containsAction(audit.body, action) {
			t.Fatalf("audit %s missing: %s", action, audit.raw)
		}
	}
}

func containsAction(body map[string]any, action string) bool {
	entries, _ := body["entries"].([]any)
	for _, e := range entries {
		if m, ok := e.(map[string]any); ok && m["action"] == action {
			return true
		}
	}
	return false
}
