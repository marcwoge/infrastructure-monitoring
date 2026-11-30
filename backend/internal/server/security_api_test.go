// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"ironwatch/internal/security"
	"ironwatch/internal/store"
	"ironwatch/internal/threatintel"
)

// fakeSecurity records which agents were queried. Its agents:
//
//	001 web1    group ironwatch-acme   (system acme/web1)
//	002 db1     group ironwatch-other  (system other/db1)
//	003 orphan  no group, no system    (administrators only)
//	004 web1    group ironwatch-other  (system other/web1 – same name as acme's system)
//	005 legacy1 no group               (enrolled before tenant groups; the only system of that name is in acme)
type fakeSecurity struct {
	mu     sync.Mutex
	agents [][]string
}

func (f *fakeSecurity) seen(a []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.agents = append(f.agents, a)
}

func in(ids []string, id string) bool { return ids == nil || slices.Contains(ids, id) }

func (f *fakeSecurity) Available() bool { return true }
func (f *fakeSecurity) Events(_ context.Context, q security.EventQuery) ([]security.Event, int, error) {
	f.seen(q.AgentIDs)
	var out []security.Event
	for _, e := range []security.Event{
		{AgentID: "001", Agent: "web1", Level: 10, Severity: "medium", Description: "acme"},
		{AgentID: "004", Agent: "web1", Level: 12, Severity: "high", Description: "other"},
	} {
		if in(q.AgentIDs, e.AgentID) {
			out = append(out, e)
		}
	}
	return out, len(out), nil
}
func (f *fakeSecurity) Stats(_ context.Context, q security.EventQuery, _ time.Duration) (security.EventStats, error) {
	f.seen(q.AgentIDs)
	st := security.EventStats{BySeverity: map[string]int{}, ByAgent: map[string]map[string]int{}}
	for id, sev := range map[string]string{"001": "medium", "004": "high"} {
		if in(q.AgentIDs, id) {
			st.BySeverity[sev]++
			st.ByAgent[id] = map[string]int{sev: 1}
		}
	}
	return st, nil
}
func (f *fakeSecurity) VulnSummary(_ context.Context, ids []string) ([]security.VulnCounts, error) {
	f.seen(ids)
	all := []security.VulnCounts{
		{AgentID: "001", Counts: map[string]int{"critical": 2}, Total: 2},
		{AgentID: "002", Counts: map[string]int{"high": 5}, Total: 5},
		{AgentID: "004", Counts: map[string]int{"low": 7}, Total: 7},
	}
	return slices.DeleteFunc(all, func(v security.VulnCounts) bool { return !in(ids, v.AgentID) }), nil
}
func (f *fakeSecurity) Vulnerabilities(_ context.Context, q security.VulnQuery) ([]security.Vulnerability, int, error) {
	f.seen(q.AgentIDs)
	all := []security.Vulnerability{
		{ID: "CVE-1", Severity: "critical", Score: 9.81, Agents: []string{"web1", "db1", "web1"}, AgentIDs: []string{"001", "002", "004"}, Packages: []string{"linux-image-cloud-amd64 6.12.117-1"},
			OS: []security.OS{{Platform: "debian", Version: "13"}, {Platform: "debian", Version: "12"}, {Platform: "ubuntu", Version: "24.04"}}},
		{ID: "CVE-2", Severity: "medium", Score: 5.3, Agents: []string{"web1"}, AgentIDs: []string{"001"}, Remedy: []security.Remedy{{Package: "openssl", Status: "fixed", Version: "3.0.18"}}},
	}
	if q.Severities != nil && len(q.Severities) == 1 && q.Severities[0] == "critical" {
		all = all[:1]
	}
	var out []security.Vulnerability
	for _, v := range all {
		if q.IDs != nil && !slices.Contains(q.IDs, v.ID) {
			continue
		}
		// like the indexer: only the documents of the queried agents count
		w := v
		w.Agents, w.AgentIDs = nil, nil
		for i, id := range v.AgentIDs {
			if in(q.AgentIDs, id) {
				w.Agents, w.AgentIDs = append(w.Agents, v.Agents[i]), append(w.AgentIDs, id)
			}
		}
		if len(w.AgentIDs) > 0 {
			out = append(out, w)
		}
	}
	return out, len(out), nil
}
func (f *fakeSecurity) Systems(_ context.Context, ids []string) ([]security.SystemOS, error) {
	f.seen(ids)
	all := []security.SystemOS{
		{AgentID: "001", Agent: "web1", Name: "Debian GNU/Linux", Platform: "debian", Version: "11", Major: "11"},
		{AgentID: "002", Agent: "db1", Name: "Ubuntu", Platform: "ubuntu", Version: "24.04.3 LTS", Major: "24", Minor: "04"},
	}
	return slices.DeleteFunc(all, func(s security.SystemOS) bool { return !in(ids, s.AgentID) }), nil
}
func (f *fakeSecurity) Packages(_ context.Context, ids, _, _ []string) ([]security.Package, error) {
	f.seen(ids)
	all := []security.Package{{AgentID: "002", Agent: "db1", Name: "docker-ce", Version: "5:29.1.3-1~ubuntu.24.04~noble"}}
	return slices.DeleteFunc(all, func(p security.Package) bool { return !in(ids, p.AgentID) }), nil
}
func (f *fakeSecurity) Recent(_ context.Context, minLevel int, _ time.Time) ([]security.RuleHits, error) {
	all := []security.RuleHits{
		{AgentID: "001", Agent: "web1", RuleID: "5710", Description: "acme brute force", Level: 12, Count: 3},
		{AgentID: "004", Agent: "web1", RuleID: "100", Description: "other rootkit", Level: 15, Count: 1},
	}
	return slices.DeleteFunc(all, func(h security.RuleHits) bool { return h.Level < minLevel }), nil
}
func (f *fakeSecurity) SCA(_ context.Context, ids []string) ([]security.SCAResult, error) {
	f.seen(ids)
	all := []security.SCAResult{
		{AgentID: "001", PolicyID: "cis_debian12", Name: "CIS Debian 12", Pass: 60, Fail: 40, Score: 60},
		{AgentID: "002", PolicyID: "cis_ubuntu24", Name: "CIS Ubuntu 24.04", Pass: 90, Fail: 10, Score: 90},
	}
	return slices.DeleteFunc(all, func(p security.SCAResult) bool { return !in(ids, p.AgentID) }), nil
}
func (f *fakeSecurity) AgentVulns(_ context.Context, ids, sevs, cves []string) ([]security.AgentVuln, bool, error) {
	f.seen(ids)
	all := []security.AgentVuln{
		{AgentID: "001", CVE: "CVE-1", Severity: "critical"}, {AgentID: "001", CVE: "CVE-3", Severity: "critical"},
		{AgentID: "002", CVE: "CVE-1", Severity: "critical"}, {AgentID: "002", CVE: "CVE-4", Severity: "high"},
		{AgentID: "004", CVE: "CVE-1", Severity: "critical"}, {AgentID: "004", CVE: "CVE-5", Severity: "low"},
	}
	return slices.DeleteFunc(all, func(v security.AgentVuln) bool {
		return !slices.Contains(ids, v.AgentID) || !(slices.Contains(sevs, v.Severity) || slices.Contains(cves, v.CVE))
	}), true, nil
}
func (f *fakeSecurity) CVEs(context.Context) ([]string, error) {
	return []string{"CVE-1", "CVE-2"}, nil
}
func (f *fakeSecurity) Agents(context.Context) ([]security.Agent, error) {
	return []security.Agent{
		{ID: "001", Name: "web1", Status: "active", Groups: []string{"default", "ironwatch-acme"}},
		{ID: "002", Name: "db1", Status: "active", Groups: []string{"default", "ironwatch-other"}},
		{ID: "003", Name: "orphan", Status: "disconnected"},
		{ID: "004", Name: "web1", Status: "active", Groups: []string{"ironwatch-other"}},
		{ID: "005", Name: "legacy1", Status: "active", Groups: []string{"default"}},
	}, nil
}

func TestSecurityScope(t *testing.T) {
	e := newEnv(t)
	fake := &fakeSecurity{}
	e.srv.opt.Security = fake
	ctx := context.Background()
	a := e.adminClient()
	a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "acme", "name": "Acme"}, 201)
	a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "other", "name": "Other"}, 201)
	for _, h := range []store.HostRecord{
		{Tenant: "acme", Host: "web1", OS: "linux"}, {Tenant: "acme", Host: "legacy1", OS: "linux"},
		{Tenant: "other", Host: "db1", OS: "linux"}, {Tenant: "other", Host: "web1", OS: "linux"},
	} {
		h.LastSeen = time.Now()
		if err := e.st.UpsertHost(ctx, h); err != nil {
			t.Fatal(err)
		}
	}
	hostID := func(tenant, name string) int64 {
		hs, err := e.st.ListHosts(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range hs {
			if h.Tenant == tenant && h.Host == name {
				return h.ID
			}
		}
		t.Fatalf("no host %s/%s", tenant, name)
		return 0
	}

	// administrators see everything, including agents without a system; same-named agents stay apart
	r := a.expect("GET", "/api/v1/security/overview?range=24h", nil, 200)
	rows := r.body["agents"].([]any)
	if len(rows) != 5 {
		t.Fatalf("admin agents: %s", r.raw)
	}
	if fake.agents[len(fake.agents)-1] != nil {
		t.Error("admin queries must not filter agents")
	}
	for _, x := range rows {
		row := x.(map[string]any)
		want := map[string]string{"001": "acme", "002": "other", "003": "", "004": "other", "005": "acme"}[row["id"].(string)]
		if got, _ := row["tenant"].(string); got != want {
			t.Errorf("agent %v: tenant %q, want %q", row["id"], got, want)
		}
		if row["id"] == "004" && (row["hostId"].(float64) != float64(hostID("other", "web1")) || row["vulns"].(map[string]any)["low"].(float64) != 7) {
			t.Errorf("agent 004 must belong to other/web1: %v", row)
		}
	}

	ur := a.expect("POST", "/api/v1/users", map[string]any{"username": "cust", "role": "viewer", "tenants": []string{"acme"}}, 201)
	c := e.client()
	tmp := ur.body["temporaryPassword"].(string)
	c.expect("POST", "/api/v1/auth/login", map[string]string{"username": "cust", "password": tmp}, 200)
	c.expect("POST", "/api/v1/auth/password", map[string]string{"currentPassword": tmp, "newPassword": "customer-password"}, 200)

	fake.agents = nil
	r = c.expect("GET", "/api/v1/security/overview?range=24h", nil, 200)
	agents := r.body["agents"].([]any)
	if len(agents) != 2 || agents[0].(map[string]any)["id"] != "005" || agents[1].(map[string]any)["id"] != "001" {
		t.Fatalf("customer agents: %s", r.raw)
	}
	if v := r.body["vulns"].(map[string]any); v["high"] != nil || v["low"] != nil || v["critical"].(float64) != 2 {
		t.Errorf("customer vuln totals include other tenants: %s", r.raw)
	}
	for _, q := range fake.agents {
		if strings.Join(q, ",") != "001,005" {
			t.Errorf("customer query filtered on %v", q)
		}
	}
	// a system of another tenant is not reachable via ?host=, and a same-named one only shows the own agent
	r = c.expect("GET", "/api/v1/security/events?host=db1", nil, 200)
	if r.body["total"].(float64) != 0 {
		t.Errorf("foreign host: %s", r.raw)
	}
	r = c.expect("GET", "/api/v1/security/events?host=WEB1", nil, 200)
	if ev := r.body["events"].([]any); len(ev) != 1 || ev[0].(map[string]any)["description"] != "acme" ||
		ev[0].(map[string]any)["hostId"].(float64) != float64(hostID("acme", "web1")) {
		t.Errorf("same-named host of another tenant leaked: %s", r.raw)
	}
	r = c.expect("GET", "/api/v1/security/vulnerabilities?severity=critical", nil, 200)
	sys := r.body["vulnerabilities"].([]any)[0].(map[string]any)["systems"].([]any)
	if len(sys) != 1 || sys[0].(map[string]any)["agentId"] != "001" || r.body["vulnerabilities"].([]any)[0].(map[string]any)["score"].(float64) != 9.8 {
		t.Errorf("vulnerability systems: %s", r.raw)
	}

	// the system page of other/web1 shows agent 004 only, acme/web1 agent 001 only
	r = a.expect("GET", fmt.Sprintf("/api/v1/hosts/%d/security", hostID("other", "web1")), nil, 200)
	if r.body["agent"].(map[string]any)["id"] != "004" || r.body["vulns"].(map[string]any)["low"].(float64) != 7 || r.body["vulns"].(map[string]any)["critical"] != nil {
		t.Errorf("other/web1: %s", r.raw)
	}
	r = c.expect("GET", fmt.Sprintf("/api/v1/hosts/%d/security", hostID("acme", "web1")), nil, 200)
	if r.body["agent"].(map[string]any)["id"] != "001" || r.body["vulns"].(map[string]any)["low"] != nil {
		t.Errorf("acme/web1: %s", r.raw)
	}
	c.expect("GET", fmt.Sprintf("/api/v1/hosts/%d/security", hostID("other", "web1")), nil, 404)

	// switched off in the integrations: 404
	a.expect("PUT", "/api/v1/settings/integrations", map[string]any{"wazuh": map[string]any{"enabled": false}}, 200)
	c.expect("GET", "/api/v1/security/overview", nil, 404)
}

// CVE-2 is in the KEV catalogue: it comes first although CVE-1 is more severe, and exploited=1 lists only it.
func TestVulnerabilityPriority(t *testing.T) {
	e := newEnv(t)
	e.srv.opt.Security = &fakeSecurity{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/kev" {
			_, _ = w.Write([]byte(`{"dateReleased":"2026-11-23","vulnerabilities":[{"cveID":"CVE-2","dateAdded":"2026-10-27","knownRansomwareCampaignUse":"Known"}]}`))
			return
		}
		if r.URL.Path == "/debian" {
			_, _ = w.Write([]byte(`{"linux":{"CVE-1":{"releases":{
				"trixie":{"status":"open","nodsa_reason":"postponed"},
				"bookworm":{"status":"resolved","fixed_version":"6.1.192-2"}}}}}`))
			return
		}
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		_, _ = z.Write([]byte("cve,epss,percentile\nCVE-1,0.001,0.2\nCVE-2,0.9,0.99\n"))
		_ = z.Close()
		_, _ = w.Write(b.Bytes())
	}))
	defer srv.Close()
	intel := threatintel.New()
	intel.KEVURL, intel.EPSSURL, intel.DebianURL = srv.URL+"/kev", srv.URL+"/epss", srv.URL+"/debian"
	intel.EOLURL = ""
	intel.SetEnabled(true)
	if err := intel.Refresh(context.Background(), []string{"CVE-1", "CVE-2"}); err != nil {
		t.Fatal(err)
	}
	e.srv.opt.ThreatIntel = intel
	a := e.adminClient()

	r := a.expect("GET", "/api/v1/security/vulnerabilities", nil, 200)
	list := r.body["vulnerabilities"].([]any)
	first := list[0].(map[string]any)
	if rem, _ := first["remedy"].([]any); len(rem) != 1 || rem[0].(map[string]any)["version"] != "3.0.18" || rem[0].(map[string]any)["status"] != "fixed" {
		t.Errorf("remedy: %s", r.raw)
	}
	if first["id"] != "CVE-2" || first["intel"].(map[string]any)["kev"] != true || first["intel"].(map[string]any)["ransomware"] != true {
		t.Fatalf("priority order: %s", r.raw)
	}
	r = a.expect("GET", "/api/v1/security/vulnerabilities?sort=severity", nil, 200)
	if r.body["vulnerabilities"].([]any)[0].(map[string]any)["id"] != "CVE-1" {
		t.Errorf("severity order: %s", r.raw)
	}
	// Debian fix state per release of the affected systems (Ubuntu has none), sorted by codename
	fix, _ := list[1].(map[string]any)["fix"].([]any)
	if len(fix) != 2 {
		t.Fatalf("fix: %s", r.raw)
	}
	if b := fix[0].(map[string]any); b["release"] != "bookworm" || b["status"] != "fixed" || b["fixedVersion"] != "6.1.192-2" || b["package"] != "linux" {
		t.Errorf("bookworm: %v", b)
	}
	if tr := fix[1].(map[string]any); tr["release"] != "trixie" || tr["status"] != "open" || tr["noDsa"] != "postponed" {
		t.Errorf("trixie: %v", tr)
	}
	if _, ok := first["fix"]; ok {
		t.Errorf("CVE without tracker data must have no fix state: %v", first)
	}
	r = a.expect("GET", "/api/v1/security/vulnerabilities?exploited=1", nil, 200)
	if l := r.body["vulnerabilities"].([]any); len(l) != 1 || l[0].(map[string]any)["id"] != "CVE-2" {
		t.Errorf("exploited filter: %s", r.raw)
	}
	r = a.expect("GET", "/api/v1/security/overview", nil, 200)
	if ex := r.body["exploited"].(map[string]any); ex["cves"].(float64) != 1 || ex["systems"].(float64) != 1 {
		t.Errorf("exploited summary: %s", r.raw)
	}
}

// Debian 11 on web1 is out of support, Ubuntu 24.04 and Docker 29.1 on db1 are supported.
func TestSecurityLifecycle(t *testing.T) {
	e := newEnv(t)
	e.srv.opt.Security = &fakeSecurity{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/kev":
			_, _ = w.Write([]byte(`{"dateReleased":"2026-11-23","vulnerabilities":[{"cveID":"CVE-9","dateAdded":"2026-01-01"}]}`))
		case "/eol":
			_, _ = w.Write([]byte(`{"generated_at":"2026-11-23T03:00:00+00:00","result":[
				{"name":"debian","label":"Debian","releases":[{"name":"11","label":"11 (Bullseye)","isEol":true,"eolFrom":"2026-08-31"}]},
				{"name":"ubuntu","label":"Ubuntu","releases":[{"name":"24.04","label":"24.04 (LTS)","isLts":true,"eolFrom":"2029-05-31"}]},
				{"name":"docker-engine","label":"Docker Engine","releases":[{"name":"29.1","label":"29.1","eolFrom":"2099-01-15"}]}]}`))
		default:
			var b bytes.Buffer
			z := gzip.NewWriter(&b)
			_, _ = z.Write([]byte("cve,epss,percentile\n"))
			_ = z.Close()
			_, _ = w.Write(b.Bytes())
		}
	}))
	defer srv.Close()
	intel := threatintel.New()
	intel.KEVURL, intel.EPSSURL, intel.DebianURL, intel.EOLURL = srv.URL+"/kev", srv.URL+"/epss", "", srv.URL+"/eol"
	a := e.adminClient()

	// without lifecycle data: no items, no summary
	e.srv.opt.ThreatIntel = intel
	r := a.expect("GET", "/api/v1/security/lifecycle", nil, 200)
	if l := r.body["items"].([]any); len(l) != 0 || r.body["summary"] != nil {
		t.Fatalf("before refresh: %s", r.raw)
	}

	intel.SetEnabled(true)
	if err := intel.Refresh(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	r = a.expect("GET", "/api/v1/security/lifecycle", nil, 200)
	items := r.body["items"].([]any)
	if len(items) != 3 {
		t.Fatalf("items: %s", r.raw)
	}
	first := items[0].(map[string]any)
	lc := first["lifecycle"].(map[string]any)
	if first["agent"] != "web1" || first["kind"] != "os" || lc["status"] != "eol" || lc["cycle"] != "11" {
		t.Errorf("first: %v", first)
	}
	if sum := r.body["summary"].(map[string]any); sum["eol"].(float64) != 1 || sum["soon"].(float64) != 0 {
		t.Errorf("summary: %v", sum)
	}
	var docker bool
	for _, it := range items {
		m := it.(map[string]any)
		docker = docker || (m["kind"] == "software" && m["agent"] == "db1" && m["lifecycle"].(map[string]any)["product"] == "docker-engine")
	}
	if !docker {
		t.Errorf("docker-ce not matched: %s", r.raw)
	}
	r = a.expect("GET", "/api/v1/security/overview", nil, 200)
	if sum, _ := r.body["lifecycle"].(map[string]any); sum == nil || sum["eol"].(float64) != 1 {
		t.Errorf("overview lifecycle: %s", r.raw)
	}
	r = a.expect("GET", "/api/v1/security/lifecycle?host=db1", nil, 200)
	if l := r.body["items"].([]any); len(l) != 2 {
		t.Errorf("host filter: %s", r.raw)
	}
}
