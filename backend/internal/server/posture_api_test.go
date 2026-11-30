// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"ironwatch/internal/security"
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

	// container images: a critical CVE in two packages of a running image on acme/web1 counts once; other/web1's
	// image (same host name) stays with other
	for _, im := range []struct{ tenant, cve string }{{"acme", "CVE-9"}, {"other", "CVE-8"}} {
		inv := []store.ImageInventory{{ImageID: testNginxID, Tags: []string{"nginx:1"}, Containers: []store.ImageContainer{{Name: "web", Running: true}}}}
		if err := e.st.SetImageInventory(ctx, im.tenant, "web1", store.ImageScanOK, "0.58.1", inv); err != nil {
			t.Fatal(err)
		}
		if _, err := e.st.ImagesToScan(ctx, im.tenant, "web1", time.Now(), 10); err != nil {
			t.Fatal(err)
		}
		vulns := []store.ImageVuln{
			{CVE: im.cve, Package: "libssl3", Installed: "3.0.1", Severity: "critical"},
			{CVE: im.cve, Package: "openssl", Installed: "3.0.1", Severity: "critical"},
			{CVE: "CVE-7", Package: "zlib", Installed: "1.2", Severity: "high"},
		}
		if err := e.st.SaveImageScan(ctx, im.tenant, "web1", testNginxID, store.ImageScanResult{Vulns: vulns}); err != nil {
			t.Fatal(err)
		}
	}

	r := a.expect("GET", "/api/v1/security/score", nil, 200)
	if tn := r.body["tenants"].([]any); len(tn) != 2 || tn[0].(map[string]any)["tenant"] != "acme" {
		t.Fatalf("admin tenants: %s", r.raw)
	}
	acme := r.body["tenant"].(map[string]any)
	// web1: 2 critical CVEs (8) + 1 critical image CVE (2) + 1 high event rule (3) + audit score 60 (12) + 1
	// unacknowledged alert (2) = 73; legacy1: 100; app9: no agent (25) = 75 → (73+100+75)/3 = 83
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
	if web1["score"].(float64) != 73 || web1["agentId"] != "001" {
		t.Fatalf("acme/web1: %v", web1)
	}
	cats := map[string]map[string]any{}
	for _, d := range web1["deductions"].([]any) {
		cats[d.(map[string]any)["category"].(string)] = d.(map[string]any)
	}
	if len(cats) != 5 || cats["critical"]["points"].(float64) != 8 || cats["image_critical"]["points"].(float64) != 2 || cats["config_audit"]["points"].(float64) != 12 ||
		cats["events_high"]["points"].(float64) != 3 || cats["unacknowledged"]["points"].(float64) != 2 {
		t.Errorf("acme/web1 deductions: %v", web1["deductions"])
	}
	if cats["critical"]["link"] != "/security?tenant=acme&host=web1" || cats["image_critical"]["items"].([]any)[0] != "CVE-9" {
		t.Errorf("link: %v", cats["critical"]["link"])
	}
	if byHost["app9"]["score"].(float64) != 75 || byHost["legacy1"]["score"].(float64) != 100 {
		t.Errorf("app9/legacy1: %v %v", byHost["app9"], byHost["legacy1"])
	}
	if strings.Contains(string(r.raw), "rootkit") || strings.Contains(string(r.raw), "other secret") || strings.Contains(string(r.raw), "CVE-8") {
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
	if snaps := r.body["snapshots"].([]any); len(snaps) != 1 || snaps[0].(map[string]any)["score"].(float64) != 73 {
		t.Fatalf("acme/web1 history: %s", r.raw)
	}
	// a score from partial data (configuration audits of some agents not readable) is shown but not stored
	e.srv.opt.Security = failingSCA{&fakeSecurity{}}
	tomorrow := now.AddDate(0, 0, 1)
	if err := e.srv.SnapshotScores(ctx, tomorrow); err != errPartialScore {
		t.Errorf("partial snapshot: %v", err)
	}
	if ok, err := e.st.HasScoreSnapshots(ctx, tomorrow); err != nil || ok {
		t.Errorf("partial data stored: %v %v", ok, err)
	}
	r = a.expect("GET", "/api/v1/security/score?tenant=acme", nil, 200)
	if cov := r.body["coverage"].(map[string]any); cov["partial"] != true {
		t.Errorf("partial data not marked: %s", r.raw)
	}
	// nor is one from a vulnerability query that hit its size limit
	e.srv.opt.Security = incompleteVulns{&fakeSecurity{}}
	if err := e.srv.SnapshotScores(ctx, tomorrow); err != errPartialScore {
		t.Errorf("incomplete snapshot: %v", err)
	}
	if ok, err := e.st.HasScoreSnapshots(ctx, tomorrow); err != nil || ok {
		t.Errorf("incomplete data stored: %v %v", ok, err)
	}
	e.srv.opt.Security = &fakeSecurity{}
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
	a.expect("GET", "/api/v1/security/score/history?tenant=acme&days=100000", nil, 200)

	// a caller that gives up does not cancel the shared computation
	e.srv.postureMu.Lock()
	e.srv.postureCache = nil
	e.srv.postureMu.Unlock()
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := e.srv.posture(cctx, false); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled caller: %v", err)
	}
	d, err := e.srv.posture(ctx, false)
	if err != nil || d == nil {
		t.Fatalf("after a cancelled caller: %v", err)
	}
	// an outdated score is served at once while a new one is computed
	e.srv.postureMu.Lock()
	d.at = d.at.Add(-time.Hour)
	e.srv.postureMu.Unlock()
	if again, err := e.srv.posture(ctx, false); err != nil || again != d {
		t.Errorf("stale score not served: %v", err)
	}
	e.srv.postureMu.Lock()
	run := e.srv.postureRun
	e.srv.postureMu.Unlock()
	if run != nil {
		<-run
	}
	if fresh, _ := e.srv.posture(ctx, false); fresh == d {
		t.Error("score not refreshed in the background")
	}
}

// failingSCA cannot read the configuration audit of agent 002.
type failingSCA struct{ *fakeSecurity }

func (f failingSCA) SCA(ctx context.Context, ids []string) ([]security.SCAResult, error) {
	res, _ := f.fakeSecurity.SCA(ctx, ids)
	return res, errors.New("configuration audit of 1 of 3 agents not readable")
}

// incompleteVulns reports that the vulnerability query hit its page limit.
type incompleteVulns struct{ *fakeSecurity }

func (f incompleteVulns) AgentVulns(ctx context.Context, ids, sevs, cves []string) ([]security.AgentVuln, bool, error) {
	list, _, err := f.fakeSecurity.AgentVulns(ctx, ids, sevs, cves)
	return list, false, err
}

// TestPosturePanic: a computation that panics fails its callers instead of leaving them waiting, and the next one runs.
func TestPosturePanic(t *testing.T) {
	s := &Server{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	s.postureCompute = func(context.Context) (*postureData, error) { panic("boom") }
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := s.posture(ctx, false); err == nil || !strings.Contains(err.Error(), "panicked") {
		t.Fatalf("panic: %v", err)
	}
	want := &postureData{at: time.Now()}
	s.postureCompute = func(context.Context) (*postureData, error) { return want, nil }
	if d, err := s.posture(ctx, false); err != nil || d != want {
		t.Fatalf("after a panic: %v %v", d, err)
	}
}
