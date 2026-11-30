// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"ironwatch/internal/store"
)

// TestSecurityScore checks the score, its drill-down, the compliance view and the snapshots, and that users limited
// to a tenant see nothing of other tenants (fakeSecurity: agents 001 web1 and 005 legacy1 belong to acme, 002 db1
// and 004 web1 to other).
func TestSecurityScore(t *testing.T) {
	e := newEnv(t)
	e.srv.opt.Security = &fakeSecurity{}
	ctx := context.Background()
	a := e.adminClient()
	a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "acme", "name": "Acme"}, 201)
	a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "other", "name": "Other"}, 201)
	for _, h := range []store.HostRecord{
		{Tenant: "acme", Host: "web1", OS: "linux"}, {Tenant: "acme", Host: "legacy1", OS: "linux"},
		{Tenant: "acme", Host: "app9", OS: "linux"},      // no security agent
		{Tenant: "acme", Host: "switch1", OS: "network"}, // a device: not scored
		{Tenant: "other", Host: "db1", OS: "linux"}, {Tenant: "other", Host: "web1", OS: "linux"},
	} {
		h.LastSeen = time.Now()
		if err := e.st.UpsertHost(ctx, h); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	for _, al := range []store.Alert{
		{Fingerprint: "f1", RuleKind: "vuln_exploited", Severity: "critical", Status: "firing", Tenant: "acme", Host: "web1", Subject: "CVE-1", StartedAt: now, FiringAt: &now},
		{Fingerprint: "f2", RuleKind: "security_event", Severity: "critical", Status: "firing", Tenant: "other", Host: "db1", Subject: "other secret alert", StartedAt: now, FiringAt: &now},
		{Fingerprint: "f3", RuleKind: "cpu_high", Severity: "warning", Status: "firing", Tenant: "acme", Host: "legacy1", Subject: "cpu", StartedAt: now, FiringAt: &now},
	} {
		if _, err := e.st.InsertAlert(ctx, al); err != nil {
			t.Fatal(err)
		}
	}

	r := a.expect("GET", "/api/v1/security/score", nil, 200)
	if tn := r.body["tenants"].([]any); len(tn) != 2 || tn[0].(map[string]any)["tenant"] != "acme" {
		t.Fatalf("admin tenants: %s", r.raw)
	}
	acme := r.body["tenant"].(map[string]any)
	// web1: 2 critical findings (8) + 1 high event rule (3) + audit score 60 (12) + 1 unacknowledged alert (2) = 75;
	// legacy1: 100; app9: no agent (25) = 75 → (75+100+75)/3 = 83
	if acme["tenant"] != "acme" || acme["score"].(float64) != 83 {
		t.Fatalf("acme score: %s", r.raw)
	}
	systems := acme["systems"].([]any)
	if len(systems) != 3 {
		t.Fatalf("acme systems (switch1 must be left out): %s", r.raw)
	}
	byHost := map[string]map[string]any{}
	for _, x := range systems {
		s := x.(map[string]any)
		byHost[s["host"].(string)] = s
	}
	web1 := byHost["web1"]
	if web1["score"].(float64) != 75 || web1["agentId"] != "001" {
		t.Fatalf("acme/web1: %v", web1)
	}
	cats := map[string]map[string]any{}
	for _, d := range web1["deductions"].([]any) {
		cats[d.(map[string]any)["category"].(string)] = d.(map[string]any)
	}
	if len(cats) != 4 || cats["critical"]["points"].(float64) != 8 || cats["config_audit"]["points"].(float64) != 12 ||
		cats["events_high"]["points"].(float64) != 3 || cats["unacknowledged"]["points"].(float64) != 2 {
		t.Errorf("acme/web1 deductions: %v", web1["deductions"])
	}
	if cats["critical"]["link"] != "/security?host=web1" {
		t.Errorf("link: %v", cats["critical"]["link"])
	}
	if byHost["app9"]["score"].(float64) != 75 || byHost["legacy1"]["score"].(float64) != 100 {
		t.Errorf("app9/legacy1: %v %v", byHost["app9"], byHost["legacy1"])
	}
	if strings.Contains(string(r.raw), "rootkit") || strings.Contains(string(r.raw), "other secret") {
		t.Errorf("findings of other/web1 or other/db1 in acme's score: %s", r.raw)
	}
	// other/web1 has the same name as acme/web1 but its own (critical) event
	r = a.expect("GET", "/api/v1/security/score?tenant=other&host=web1", nil, 200)
	if s := r.body["tenant"].(map[string]any)["systems"].([]any); len(s) != 1 || !strings.Contains(string(r.raw), "other rootkit") {
		t.Errorf("other/web1: %s", r.raw)
	}
	a.expect("GET", "/api/v1/security/score?tenant=acme&host=nothere", nil, 404)

	r = a.expect("GET", "/api/v1/security/compliance?tenant=acme", nil, 200)
	if fws := r.body["frameworks"].([]any); len(fws) != 2 {
		t.Fatalf("frameworks: %s", r.raw)
	}

	// snapshots: once per day
	if err := e.srv.SnapshotScores(ctx, now); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.SnapshotScores(ctx, now); err != nil {
		t.Fatal(err)
	}
	r = a.expect("GET", "/api/v1/security/score/history?tenant=acme", nil, 200)
	snaps := r.body["snapshots"].([]any)
	if len(snaps) != 1 || snaps[0].(map[string]any)["score"].(float64) != 83 || snaps[0].(map[string]any)["systems"].(float64) != 3 {
		t.Fatalf("acme history: %s", r.raw)
	}
	r = a.expect("GET", "/api/v1/security/score/history?tenant=acme&host=WEB1", nil, 200)
	if snaps := r.body["snapshots"].([]any); len(snaps) != 1 || snaps[0].(map[string]any)["score"].(float64) != 75 {
		t.Fatalf("acme/web1 history: %s", r.raw)
	}
	if n, err := e.st.PurgeScoreSnapshots(ctx, now.AddDate(0, 0, 1)); err != nil || n != 7 {
		t.Errorf("purge: %d %v (want 2 tenants + 5 systems)", n, err)
	}

	// a user limited to acme
	ur := a.expect("POST", "/api/v1/users", map[string]any{"username": "cust", "role": "viewer", "tenants": []string{"acme"}}, 201)
	c := e.client()
	tmp := ur.body["temporaryPassword"].(string)
	c.expect("POST", "/api/v1/auth/login", map[string]string{"username": "cust", "password": tmp}, 200)
	c.expect("POST", "/api/v1/auth/password", map[string]string{"currentPassword": tmp, "newPassword": "customer-password"}, 200)
	r = c.expect("GET", "/api/v1/security/score", nil, 200)
	if tn := r.body["tenants"].([]any); len(tn) != 1 || tn[0].(map[string]any)["tenant"] != "acme" {
		t.Fatalf("customer tenants: %s", r.raw)
	}
	if strings.Contains(string(r.raw), "other") || strings.Contains(string(r.raw), "db1") {
		t.Errorf("customer sees another tenant: %s", r.raw)
	}
	c.expect("GET", "/api/v1/security/score?tenant=other", nil, 404)
	c.expect("GET", "/api/v1/security/compliance?tenant=other", nil, 404)
	c.expect("GET", "/api/v1/security/score/history?tenant=other", nil, 404)
	c.expect("GET", "/api/v1/security/score/history", nil, 404)
	c.expect("GET", "/api/v1/security/compliance?tenant=acme", nil, 200)
}
