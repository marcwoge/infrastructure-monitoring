// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"ironwatch/internal/greenbone"
	"ironwatch/internal/posture"
	"ironwatch/internal/store"
	"ironwatch/internal/threatintel"
)

type networkList struct {
	Vulnerabilities []networkFindingRow `json:"vulnerabilities"`
	Total           int                 `json:"total"`
	Connections     []networkStatus     `json:"connections"`
}

func (c *client) networkVulns(t *testing.T, query string) networkList {
	t.Helper()
	var out networkList
	if err := json.Unmarshal(c.expect("GET", "/api/v1/security/network"+query, nil, 200).raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestGreenboneIntegration(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a := e.adminClient()

	// CVE-2026-10001 is actively exploited
	kev := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/kev" {
			_, _ = w.Write([]byte(`{"dateReleased":"2026-11-23","vulnerabilities":[{"cveID":"CVE-2026-10001","dateAdded":"2026-11-02"}]}`))
			return
		}
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		_, _ = z.Write([]byte("cve,epss,percentile\nCVE-2026-10004,0.2,0.9\n"))
		_ = z.Close()
		_, _ = w.Write(b.Bytes())
	}))
	defer kev.Close()
	intel := threatintel.New()
	intel.KEVURL, intel.EPSSURL, intel.DebianURL, intel.EOLURL = kev.URL+"/kev", kev.URL+"/epss", "", ""
	intel.SetEnabled(true)
	if err := intel.Refresh(ctx, []string{"CVE-2026-10001"}); err != nil {
		t.Fatal(err)
	}
	e.srv.opt.ThreatIntel = intel

	acme := int64(a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "acme", "name": "Acme"}, 201).body["id"].(float64))
	other := int64(a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "other", "name": "Other"}, 201).body["id"].(float64))
	now := time.Now()
	// the same host name in two tenants
	for _, h := range []store.HostRecord{{Tenant: "acme", Site: "hq", Host: "web01", LastSeen: now}, {Tenant: "other", Host: "web01", LastSeen: now}} {
		if err := e.st.UpsertHost(ctx, h); err != nil {
			t.Fatal(err)
		}
	}
	hostID := func(tenant, host string) int64 {
		hosts, _ := e.st.ListHosts(ctx)
		for _, h := range hosts {
			if h.Tenant == tenant && h.Host == host {
				return h.ID
			}
		}
		return 0
	}
	a.expect("POST", "/api/v1/devices", map[string]any{"tenantId": acme, "name": "mail-gw", "address": "198.51.100.21", "modules": "system",
		"snmpVersion": "2c", "enabled": true, "secret": map[string]string{"community": "c"}}, 200)
	token := a.expect("POST", "/api/v1/agent-tokens", map[string]any{"tenantId": acme, "name": "site", "kind": "collector"}, 201).body["token"].(string)
	otherToken := a.expect("POST", "/api/v1/agent-tokens", map[string]any{"tenantId": other, "name": "x", "kind": "collector"}, 201).body["token"].(string)
	for _, c := range []struct{ token, id string }{{token, "collector-hq"}, {otherToken, "collector-other"}} {
		if st, _ := agentCall(t, e, c.token, "GET", "/agent/module?role=collector&site=hq&id="+c.id, nil); st != 200 {
			t.Fatalf("collector registration: %d", st)
		}
	}

	// ---- configuration ----
	central := map[string]any{"name": "Central GVM", "address": "192.0.2.200:9390", "verifyTls": true, "username": "ironwatch",
		"password": "gvm-s3cret", "enabled": true}
	for field, bad := range map[string]map[string]any{
		"address":  {"address": "/run/gvmd/gvmd.sock"}, // unix socket only on a collector
		"password": {"password": ""},
		"minQod":   {"minQod": 150},
		"name":     {"name": ""},
		"ca":       {"ca": "not a certificate"},
	} {
		in := map[string]any{}
		for k, v := range central {
			in[k] = v
		}
		for k, v := range bad {
			in[k] = v
		}
		if r := a.call("POST", "/api/v1/greenbone/connections", in); r.body["field"] != field {
			t.Fatalf("%s: %s", field, r.raw)
		}
	}
	centralID := int64(a.expect("POST", "/api/v1/greenbone/connections", central, 200).body["id"].(float64))
	site := map[string]any{"name": "HQ GVM", "tenant": "acme", "collector": "collector-hq", "address": "/run/gvmd/gvmd.sock",
		"username": "ironwatch", "password": "site-s3cret", "enabled": true, "taskFilter": "tag=ironwatch"}
	if r := a.call("POST", "/api/v1/greenbone/connections", map[string]any{"name": "x", "tenant": "acme", "collector": "collector-other",
		"address": "/run/gvmd/gvmd.sock", "username": "u", "password": "p"}); r.body["field"] != "collector" {
		t.Fatalf("foreign collector: %s", r.raw)
	}
	siteID := int64(a.expect("POST", "/api/v1/greenbone/connections", site, 200).body["id"].(float64))
	list := a.expect("GET", "/api/v1/greenbone/connections", nil, 200)
	if strings.Contains(string(list.raw), "s3cret") || !strings.Contains(string(list.raw), `"minQod":70`) ||
		!strings.Contains(string(list.raw), `"username":"ironwatch"`) || !strings.Contains(string(list.raw), `"hasCredentials":true`) {
		t.Fatalf("list: %s", list.raw)
	}
	// another address with the stored password: enter it again
	if r := a.call("PUT", "/api/v1/greenbone/connections/"+itoa(centralID), map[string]any{"name": "Central GVM", "address": "203.0.113.9:9390",
		"verifyTls": true, "username": "ironwatch", "enabled": true}); r.body["error"] != "secret_required" {
		t.Fatalf("password kept for a new address: %s", r.raw)
	}
	// so would switching TLS verification off
	if r := a.call("PUT", "/api/v1/greenbone/connections/"+itoa(centralID), map[string]any{"name": "Central GVM", "address": "192.0.2.200:9390",
		"verifyTls": false, "username": "ironwatch", "enabled": true}); r.body["error"] != "secret_required" {
		t.Fatalf("password kept without TLS verification: %s", r.raw)
	}
	a.expect("PUT", "/api/v1/greenbone/connections/"+itoa(centralID), map[string]any{"name": "Central GVM", "address": "192.0.2.200:9390",
		"verifyTls": true, "username": "ironwatch", "enabled": true, "intervalMinutes": 120}, 200)

	// operators do not manage connections
	op := e.loginAs(a, "operator-acme", "operator", []string{"acme"})
	op.expect("GET", "/api/v1/greenbone/connections", nil, 403)
	op.expect("POST", "/api/v1/greenbone/connections/"+itoa(siteID)+"/run", nil, 403)

	// ---- the site collector reads its connection ----
	claim := func(tok, collector string) []greenbone.Job {
		st, raw := agentCall(t, e, tok, "POST", "/agent/greenbone/claim?id="+collector, nil)
		if st != 200 {
			t.Fatalf("claim %s: %d %s", collector, st, raw)
		}
		var r struct{ Jobs []greenbone.Job }
		_ = json.Unmarshal(raw, &r)
		return r.Jobs
	}
	if jobs := claim(otherToken, "collector-other"); len(jobs) != 0 {
		t.Fatalf("other tenant got jobs: %+v", jobs)
	}
	jobs := claim(token, "collector-hq")
	if len(jobs) != 1 || jobs[0].Connection != siteID || jobs[0].Password != "site-s3cret" || jobs[0].Address != "/run/gvmd/gvmd.sock" ||
		!jobs[0].VerifyTLS || jobs[0].MinQoD != 70 || jobs[0].TaskFilter != "tag=ironwatch" {
		t.Fatalf("jobs: %+v", jobs)
	}
	if again := claim(token, "collector-hq"); len(again) != 0 {
		t.Fatal("fetch handed out twice")
	}
	siteReport := greenbone.Report{Connection: siteID, Version: "22.7",
		Reports: []greenbone.TaskReport{{TaskID: "t1", Task: "Servers weekly", ReportID: "r1", Time: "2026-11-29T02:14:51Z", Results: 4}},
		Results: []greenbone.Result{
			{Host: "192.0.2.10", Hostname: "web01.example.org", Port: "443/tcp", OID: "1.3.6.1.4.1.25623.1.0.900001", Name: "Example HTTP server RCE",
				Severity: 9.8, QoD: 80, CVEs: []string{"CVE-2026-10001", "CVE-2026-10002"}, Solution: "Update.", SolutionType: "VendorFix", Task: "Servers weekly"},
			{Host: "192.0.2.10", Hostname: "web01.example.org", Port: "22/tcp", OID: "1.3.6.1.4.1.25623.1.0.900002", Name: "SSH weak KEX", Severity: 5.3, QoD: 95},
			{Host: "192.0.2.10", Port: "80/tcp", OID: "1.3.6.1.4.1.25623.1.0.900007", Name: "Banner guess", Severity: 7.5, QoD: 30}, // below QoD
			{Host: "not-an-ip", Port: "80/tcp", OID: "1.3.6.1.4.1.25623.1.0.900008", Name: "Bogus", Severity: 7.5, QoD: 99},
		}}
	if st, _ := agentCall(t, e, otherToken, "POST", "/agent/greenbone/report?id=collector-other", siteReport); st != 403 {
		t.Fatalf("report for a foreign connection: %d", st)
	}
	if st, raw := agentCall(t, e, token, "POST", "/agent/greenbone/report?id=collector-hq", siteReport); st != 204 {
		t.Fatalf("report: %d %s", st, raw)
	}
	// one report per claimed fetch
	if st, _ := agentCall(t, e, token, "POST", "/agent/greenbone/report?id=collector-hq", siteReport); st != 403 {
		t.Fatalf("report without a claimed fetch: %d", st)
	}

	// ---- the core reads the central connection (all tenants) ----
	g, err := e.st.GreenboneConnectionByID(ctx, centralID)
	if err != nil {
		t.Fatal(err)
	}
	centralReport := greenbone.Report{Connection: centralID, Results: []greenbone.Result{
		// web01 exists in two tenants: no unique system, only administrators of all tenants see it
		{Host: "192.0.2.10", Hostname: "web01.example.org", Port: "443/tcp", OID: "1.3.6.1.4.1.25623.1.0.900001", Name: "Example HTTP server RCE", Severity: 9.8, QoD: 80},
		// the SNMP device of acme, by address
		{Host: "198.51.100.21", Hostname: "mail.example.org", Port: "25/tcp", OID: "1.3.6.1.4.1.25623.1.0.900006", Name: "Mail server outdated",
			Severity: 7.5, QoD: 75, CVEs: []string{"CVE-2026-10004"}},
		// nothing monitored there
		{Host: "203.0.113.50", Port: "3389/tcp", OID: "1.3.6.1.4.1.25623.1.0.900009", Name: "RDP exposed", Severity: 6.4, QoD: 80},
	}}
	if err := e.srv.importGreenbone(ctx, g, centralReport); err != nil {
		t.Fatal(err)
	}

	all := a.networkVulns(t, "")
	if all.Total != 5 || len(all.Connections) != 2 {
		t.Fatalf("admin: %+v", all)
	}
	// exploited first
	first := all.Vulnerabilities[0]
	if !first.Intel.KEV || first.SystemKind != "host" || first.SystemID != hostID("acme", "web01") || first.Tenant != "acme" ||
		strings.Join(first.ExploitedCVEs, ",") != "CVE-2026-10001" || first.ConnectionName != "HQ GVM" || first.Severity != "critical" {
		t.Fatalf("first: %+v", first)
	}
	byIP := map[string][]networkFindingRow{}
	for _, v := range all.Vulnerabilities {
		byIP[v.IP+"|"+v.ConnectionName] = append(byIP[v.IP+"|"+v.ConnectionName], v)
	}
	if amb := byIP["192.0.2.10|Central GVM"]; len(amb) != 1 || !amb[0].Ambiguous || amb[0].Tenant != "" || amb[0].SystemKind != "" {
		t.Fatalf("ambiguous: %+v", amb)
	}
	if dev := byIP["198.51.100.21|Central GVM"]; len(dev) != 1 || dev[0].SystemKind != "device" || dev[0].System != "mail-gw" || dev[0].Tenant != "acme" {
		t.Fatalf("device: %+v", dev)
	}
	if un := a.networkVulns(t, "?match=unmatched"); un.Total != 2 {
		t.Fatalf("unmatched: %+v", un)
	}
	if ex := a.networkVulns(t, "?exploited=1"); ex.Total != 1 || ex.Vulnerabilities[0].IP != "192.0.2.10" {
		t.Fatalf("exploited: %+v", ex)
	}
	if one := a.networkVulns(t, "?tenant=acme&kind=host&system="+itoa(hostID("acme", "web01"))); one.Total != 2 {
		t.Fatalf("one system: %+v", one)
	}

	// tenant isolation: a viewer of acme sees acme's findings only, the other tenant none
	viewer := e.loginAs(a, "viewer-acme", "viewer", []string{"acme"})
	va := viewer.networkVulns(t, "")
	if va.Total != 3 {
		t.Fatalf("acme viewer: %+v", va)
	}
	for _, v := range va.Vulnerabilities {
		if v.Tenant != "acme" {
			t.Fatalf("acme viewer sees %+v", v)
		}
	}
	// the connection for all tenants appears by name; acme's own with its numbers
	if len(va.Connections) != 2 {
		t.Fatalf("acme viewer connections: %+v", va.Connections)
	}
	viewerOther := e.loginAs(a, "viewer-other", "viewer", []string{"other"})
	if vo := viewerOther.networkVulns(t, ""); vo.Total != 0 || len(vo.Connections) != 1 || vo.Connections[0].Results != 0 {
		t.Fatalf("other viewer: %+v", vo)
	}
	viewerOther.expect("GET", "/api/v1/greenbone/connections", nil, 403)

	// ---- alerts: high/critical or KEV on monitored systems ----
	hits, err := e.srv.NetworkVulns(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 2 {
		t.Fatalf("hits: %+v", hits)
	}
	for _, h := range hits {
		switch h.System {
		case "web01":
			if h.Tenant != "acme" || h.IP != "192.0.2.10" || h.Count != 1 || strings.Join(h.Exploited, ",") != "CVE-2026-10001" {
				t.Fatalf("web01 hit: %+v", h)
			}
		case "mail-gw":
			if h.Kind != "device" || h.Count != 1 || len(h.Exploited) != 0 {
				t.Fatalf("device hit: %+v", h)
			}
		default:
			t.Fatalf("unexpected hit: %+v", h)
		}
	}

	// ---- the security score counts the findings on agent hosts ----
	pd, err := e.srv.computePosture(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !pd.coverage["acme"].Network {
		t.Fatalf("coverage: %+v", pd.coverage["acme"])
	}
	exploited := false
	for _, sys := range pd.tenants["acme"].Systems {
		for _, d := range sys.Deductions {
			if sys.Host == "web01" && d.Category == posture.CatExploited && d.Count == 1 {
				exploited = true
			}
		}
	}
	if !exploited {
		t.Fatalf("score without the exploited network finding: %+v", pd.tenants["acme"])
	}
	// the connection for all tenants covers only tenants with findings from it
	if pd.coverage["other"].Network {
		t.Fatalf("other tenant covered without findings: %+v", pd.coverage["other"])
	}
	// a disabled connection does not count
	a.expect("PUT", "/api/v1/greenbone/connections/"+itoa(siteID), map[string]any{"name": "HQ GVM", "address": "/run/gvmd/gvmd.sock",
		"username": "ironwatch", "enabled": false, "taskFilter": "tag=ironwatch"}, 200)
	if pd, err = e.srv.computePosture(ctx); err != nil {
		t.Fatal(err)
	}
	for _, sys := range pd.tenants["acme"].Systems {
		for _, d := range sys.Deductions {
			if sys.Host == "web01" && d.Category == posture.CatExploited {
				t.Fatalf("disabled connection counted: %+v", sys)
			}
		}
	}
	a.expect("PUT", "/api/v1/greenbone/connections/"+itoa(siteID), map[string]any{"name": "HQ GVM", "address": "/run/gvmd/gvmd.sock",
		"username": "ironwatch", "enabled": true, "taskFilter": "tag=ironwatch"}, 200)

	// NaN or out-of-range scores (only possible from a broken report) are dropped
	if err := e.srv.importGreenbone(ctx, g, greenbone.Report{Connection: centralID, Results: append(centralReport.Results,
		greenbone.Result{Host: "203.0.113.51", Port: "80/tcp", OID: "1.3.6.1.4.1.25623.1.0.900010", Name: "NaN", Severity: math.NaN(), QoD: 99},
		greenbone.Result{Host: "203.0.113.52", Port: "80/tcp", OID: "1.3.6.1.4.1.25623.1.0.900011", Name: "Big", Severity: 11, QoD: 99})}); err != nil {
		t.Fatal(err)
	}
	if all := a.networkVulns(t, "?severity=critical,high,medium,low"); all.Total != 5 {
		t.Fatalf("after NaN import: %+v", all.Total)
	}

	// ---- the next report no longer has the critical finding: it goes; a failed fetch keeps the findings ----
	claimAgain := func() {
		if err := e.st.RequestGreenboneRun(ctx, siteID); err != nil {
			t.Fatal(err)
		}
		if jobs := claim(token, "collector-hq"); len(jobs) != 1 {
			t.Fatalf("requested run not handed out: %+v", jobs)
		}
	}
	claimAgain()
	siteReport.Results = siteReport.Results[1:2]
	if st, _ := agentCall(t, e, token, "POST", "/agent/greenbone/report?id=collector-hq", siteReport); st != 204 {
		t.Fatal("second report")
	}
	if one := a.networkVulns(t, "?tenant=acme&kind=host&system="+itoa(hostID("acme", "web01"))); one.Total != 1 || one.Vulnerabilities[0].Port != "22/tcp" {
		t.Fatalf("after fix: %+v", one)
	}
	claimAgain()
	if st, _ := agentCall(t, e, token, "POST", "/agent/greenbone/report?id=collector-hq", greenbone.Report{Connection: siteID, Error: "connect: refused"}); st != 204 {
		t.Fatal("error report")
	}
	if one := a.networkVulns(t, "?tenant=acme&kind=host&system="+itoa(hostID("acme", "web01"))); one.Total != 1 {
		t.Fatalf("a failed fetch removed findings: %+v", one)
	}
	// a truncated import does not remove findings (the left-out results may still be there)
	claimAgain()
	if st, _ := agentCall(t, e, token, "POST", "/agent/greenbone/report?id=collector-hq", greenbone.Report{Connection: siteID, Truncated: true,
		Results: []greenbone.Result{}}); st != 204 {
		t.Fatal("truncated report")
	}
	if one := a.networkVulns(t, "?tenant=acme&kind=host&system="+itoa(hostID("acme", "web01"))); one.Total != 1 {
		t.Fatalf("a truncated import removed findings: %+v", one)
	}
	claimAgain()
	if st, _ := agentCall(t, e, token, "POST", "/agent/greenbone/report?id=collector-hq", greenbone.Report{Connection: siteID, Error: "connect: refused"}); st != 204 {
		t.Fatal("error report")
	}
	if c, _ := e.st.GreenboneConnectionByID(ctx, siteID); c.LastError != "connect: refused" || c.LastSuccessAt == nil || c.LastResults != 0 || !c.Truncated {
		t.Fatalf("connection state: %+v", c)
	}

	// ---- systems removed: findings are matched again (they stay with the connection's tenant) ----
	if _, err := e.st.DeleteHost(ctx, hostID("acme", "web01")); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.rematchGreenbone(ctx); err != nil {
		t.Fatal(err)
	}
	if va := viewer.networkVulns(t, "?match=unmatched"); va.Total != 1 || va.Vulnerabilities[0].IP != "192.0.2.10" || va.Vulnerabilities[0].Tenant != "acme" {
		t.Fatalf("after host removal: %+v", va)
	}
	// the other tenant's web01 is now the only one: the central finding belongs to it
	if vo := viewerOther.networkVulns(t, ""); vo.Total != 1 || vo.Vulnerabilities[0].System != "web01" || vo.Vulnerabilities[0].Tenant != "other" {
		t.Fatalf("other after rematch: %+v", vo)
	}

	// deleting a connection removes its findings
	a.expect("DELETE", "/api/v1/greenbone/connections/"+itoa(centralID), nil, 204)
	if all := a.networkVulns(t, ""); all.Total != 1 {
		t.Fatalf("after delete: %+v", all)
	}
}

func TestGreenboneMatch(t *testing.T) {
	ix := newGBIndex(2)
	ix.add(gbSystem{Tenant: "acme", Site: "hq", Kind: "host", Name: "db01.example.org", ID: 1}, "db01.example.org")
	ix.add(gbSystem{Tenant: "acme", Site: "branch", Kind: "host", Name: "db01", ID: 2}, "db01")
	ix.add(gbSystem{Tenant: "acme", Site: "hq", Kind: "device", Name: "sw-core", ID: 3}, "192.168.1.2")
	fw := gbSystem{Tenant: "acme", Site: "hq", Kind: "extension", Name: "fw", ID: 4}
	ix.add(fw, "192.168.1.1")
	ix.add(fw, "https://fw.example.org:8443/api")
	ix.add(gbSystem{Tenant: "acme", Site: "hq", Kind: "extension", Name: "website", ID: 5}, "https://www.example.org")
	ix.add(gbSystem{Tenant: "acme", Site: "hq", Kind: "host", Name: "app", ID: 6}, "app")
	ix.add(gbSystem{Tenant: "acme", Site: "branch", Kind: "host", Name: "app", ID: 7}, "app")
	ix.add(gbSystem{Tenant: "other", Kind: "host", Name: "db01", ID: 8}, "db01")

	if m := ix.match("acme", "", "192.168.1.2", ""); m.SystemKind != "device" || m.SystemID != 3 {
		t.Fatalf("by address: %+v", m)
	}
	// full name first
	if m := ix.match("acme", "", "10.0.0.5", "DB01.example.org."); m.SystemID != 1 {
		t.Fatalf("by full name: %+v", m)
	}
	// the bare agent host name
	if m := ix.match("acme", "", "10.0.0.6", "db01.other.example"); m.SystemID != 2 {
		t.Fatalf("by bare host name: %+v", m)
	}
	// short names of device or extension addresses do not count: www.other.example is not www.example.org
	if m := ix.match("acme", "", "203.0.113.80", "www.other.example"); m.SystemKind != "" || m.Ambiguous {
		t.Fatalf("short name of an extension address: %+v", m)
	}
	// two hosts with the same bare name: ambiguous unless the collector's site decides
	if m := ix.match("acme", "", "10.0.0.7", "app.example.org"); !m.Ambiguous || m.Tenant != "acme" || m.SystemKind != "" {
		t.Fatalf("ambiguous: %+v", m)
	}
	if m := ix.match("acme", "branch", "10.0.0.7", "app.example.org"); m.SystemID != 7 {
		t.Fatalf("by site: %+v", m)
	}
	// another tenant's connection does not see acme's systems
	if m := ix.match("other", "", "192.168.1.2", ""); m.SystemKind != "" || m.Tenant != "other" {
		t.Fatalf("tenant: %+v", m)
	}
	// a connection for all tenants does not trust a private address alone (it may be another tenant's host) ...
	if m := ix.match("", "", "192.168.1.2", ""); m.SystemKind != "" || m.Tenant != "" {
		t.Fatalf("private address alone: %+v", m)
	}
	if m := ix.match("", "", "192.168.1.1", "unrelated.example.net"); m.SystemKind != "" || m.Tenant != "" {
		t.Fatalf("private address with another name: %+v", m)
	}
	// ... unless the scanned name names the same system
	if m := ix.match("", "", "192.168.1.1", "fw.example.org"); m.SystemID != 4 || m.Tenant != "acme" {
		t.Fatalf("private address and name: %+v", m)
	}
	// bare names in two tenants: no tenant
	if m := ix.match("", "", "203.0.113.9", "db01.example.net"); !m.Ambiguous || m.Tenant != "" {
		t.Fatalf("name in two tenants: %+v", m)
	}
}

// With one tenant a private address cannot belong to another tenant's network: a connection for all tenants matches
// devices and extension instances by their address. With the same address in two tenants it does not.
func TestGreenboneMatchSharedAddresses(t *testing.T) {
	single := newGBIndex(1)
	single.add(gbSystem{Tenant: "acme", Site: "hq", Kind: "device", Name: "sw-core", ID: 3}, "192.168.1.2")
	single.add(gbSystem{Tenant: "acme", Site: "hq", Kind: "extension", Name: "nas", ID: 4}, "https://10.0.0.20:5001")
	if m := single.match("", "", "192.168.1.2", ""); m.SystemID != 3 || m.Tenant != "acme" {
		t.Fatalf("single tenant, device: %+v", m)
	}
	if m := single.match("", "", "10.0.0.20", "nas.example.org"); m.SystemID != 4 || m.Tenant != "acme" {
		t.Fatalf("single tenant, extension: %+v", m)
	}

	overlap := newGBIndex(2)
	overlap.add(gbSystem{Tenant: "acme", Site: "hq", Kind: "device", Name: "sw-core", ID: 3}, "192.168.1.2")
	overlap.add(gbSystem{Tenant: "other", Site: "main", Kind: "device", Name: "printer", ID: 9}, "192.168.1.2")
	overlap.add(gbSystem{Tenant: "acme", Site: "hq", Kind: "device", Name: "ap", ID: 5}, "192.168.1.3")
	// the same address in two tenants: no system, no tenant
	if m := overlap.match("", "", "192.168.1.2", ""); m.SystemKind != "" || m.Tenant != "" || !m.Ambiguous {
		t.Fatalf("overlap: %+v", m)
	}
	// only one tenant has a system there, but another tenant may have an unmonitored host with it
	if m := overlap.match("", "", "192.168.1.3", ""); m.SystemKind != "" || m.Tenant != "" {
		t.Fatalf("one tenant, several tenants installed: %+v", m)
	}
	// ... unless the reading collector's site says where the address is
	if m := overlap.match("", "hq", "192.168.1.3", ""); m.SystemID != 5 {
		t.Fatalf("one tenant at the collector's site: %+v", m)
	}
	// tenant connections trust addresses within their tenant
	if m := overlap.match("other", "", "192.168.1.2", ""); m.SystemID != 9 {
		t.Fatalf("tenant connection: %+v", m)
	}
}
