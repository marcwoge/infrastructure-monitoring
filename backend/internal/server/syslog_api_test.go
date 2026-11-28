// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"net/http"
	"strings"
	"testing"

	"ironwatch/internal/upstream"
)

// rows of the stats query of the unknown senders (see fakeData.Logs)
var unknownSenderRows = []upstream.LogEntry{
	// central collector, default tenant
	{"tenant": "acme", "source_ip": "10.0.0.9", "messages": "5", "first": "2026-11-20T10:00:00Z", "last": "2026-11-25T10:00:00Z",
		"sample": `{"host":"fw-new","_msg":"link up"}`},
	// central collector, another tenant / no tenant
	{"tenant": "other", "source_ip": "10.0.0.8", "messages": "2", "first": "2026-11-24T10:00:00Z", "last": "2026-11-25T09:00:00Z"},
	{"source_ip": "10.0.0.7", "messages": "1", "first": "2026-11-24T10:00:00Z", "last": "2026-11-25T08:00:00Z"},
	// a configured device of the central collector: not unknown
	{"tenant": "acme", "source_ip": "10.0.0.2", "messages": "9", "first": "2026-11-24T10:00:00Z", "last": "2026-11-25T11:00:00Z"},
	// the same address at a site collector is another sender
	{"tenant": "acme", "collector": "collector-hq", "os": "collector", "source_ip": "10.0.0.2", "messages": "3", "first": "2026-11-24T10:00:00Z", "last": "2026-11-25T07:00:00Z"},
	// site collector from before the collector label
	{"tenant": "acme", "os": "collector", "source_ip": "10.0.0.6", "messages": "3", "first": "2026-11-24T10:00:00Z", "last": "2026-11-25T06:00:00Z"},
}

func TestSyslogDefaultTenantAndUnknownSenders(t *testing.T) {
	e := newEnv(t)
	a := e.adminClient()
	acme := int64(a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "acme", "name": "Acme"}, 201).body["id"].(float64))
	other := int64(a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "other", "name": "Other"}, 201).body["id"].(float64))
	token := a.expect("POST", "/api/v1/agent-tokens", map[string]any{"tenantId": acme, "name": "site", "kind": "collector"}, 201).body["token"].(string)
	if st, _ := agentCall(t, e, token, "GET", "/agent/module?role=collector&site=hq&id=collector-hq", nil); st != 200 {
		t.Fatalf("collector registration: %d", st)
	}
	a.expect("POST", "/api/v1/devices", map[string]any{"tenantId": acme, "name": "sw-core", "address": "10.0.0.2", "modules": "system",
		"snmpVersion": "2c", "enabled": true, "secret": map[string]string{"community": "s3cret"}}, 200)

	central := func() string {
		st, raw := agentCall(t, e, "central-secret", "GET", "/agent/module?role=collector&id=central", nil)
		if st != 200 {
			t.Fatalf("central module: %d %s", st, raw)
		}
		return string(raw)
	}
	const defaultRule = "target_label  = \"tenant\"\n      replacement   = \"other\""
	if strings.Contains(central(), "replacement   = \"other\"") {
		t.Fatal("no default tenant configured yet")
	}

	// settings: central collector only, existing tenants only, admins only
	s := a.expect("GET", "/api/v1/settings/syslog", nil, 200)
	if s.body["centralTenantId"] != nil || len(s.body["siteCollectors"].([]any)) != 1 {
		t.Fatalf("settings: %s", s.raw)
	}
	if r := a.call("PUT", "/api/v1/settings/syslog", map[string]any{"collector": "collector-hq", "tenantId": other}); r.status != 422 || r.body["field"] != "collector" {
		t.Fatalf("site collector default accepted: %d %s", r.status, r.raw)
	}
	if r := a.call("PUT", "/api/v1/settings/syslog", map[string]any{"tenantId": 999999}); r.status != 422 || r.body["field"] != "tenantId" {
		t.Fatalf("unknown tenant accepted: %d %s", r.status, r.raw)
	}
	a.expect("PUT", "/api/v1/settings/syslog", map[string]any{"tenantId": other}, http.StatusNoContent)
	if s := a.expect("GET", "/api/v1/settings/syslog", nil, 200); s.body["centralTenantId"] != float64(other) {
		t.Fatalf("settings: %s", s.raw)
	}
	c := central()
	def, dev := strings.Index(c, defaultRule), strings.Index(c, "replacement   = \"acme\"")
	if def < 0 || dev < 0 || def > dev {
		t.Fatalf("central collector: default tenant first, then the device's tenant:\n%s", c)
	}
	// the site collector's module never sets a tenant: the gateway enforces the token's tenant
	_, raw := agentCall(t, e, token, "GET", "/agent/module?role=collector&site=hq&id=collector-hq", nil)
	if strings.Contains(string(raw), "\"tenant\"") || !strings.Contains(string(raw), `collector = "collector-hq"`) {
		t.Fatalf("site collector module:\n%s", raw)
	}
	// a collector token naming itself "central" stays an ordinary site collector of its tenant
	if st, raw := agentCall(t, e, token, "GET", "/agent/module?role=collector&id=central", nil); st != 200 || strings.Contains(string(raw), "replacement   = \"other\"") {
		t.Fatalf("site collector named central: %d\n%s", st, raw)
	}
	req, _ := http.NewRequest("GET", e.ts.URL+"/internal/ingest-auth", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.Header.Get(tenantHeader) != "acme" {
		t.Fatalf("ingest tenant of the site collector: %q", res.Header.Get(tenantHeader))
	}

	// unknown senders: admins see all of them, without the configured ones
	u := a.expect("GET", "/api/v1/logs/unknown-senders?range=7d", nil, 200)
	senders := u.body["senders"].([]any)
	ips := []string{}
	for _, x := range senders {
		m := x.(map[string]any)
		ips = append(ips, m["sourceIp"].(string)+"@"+m["collector"].(string))
	}
	if got := strings.Join(ips, " "); got != "10.0.0.9@ 10.0.0.8@ 10.0.0.7@ 10.0.0.2@collector-hq 10.0.0.6@" {
		t.Fatalf("unknown senders: %s", got)
	}
	first := senders[0].(map[string]any)
	if first["host"] != "fw-new" || first["sample"] != "link up" || first["messages"] != 5.0 || first["tenant"] != "acme" {
		t.Fatalf("sender: %v", first)
	}
	if senders[4].(map[string]any)["collectorUnknown"] != true {
		t.Fatalf("old site collector lines: %v", senders[4])
	}

	// restricted users see only their tenants – no other tenant, nothing unassigned
	ur := a.expect("POST", "/api/v1/users", map[string]any{"username": "cust", "role": "viewer", "tenants": []string{"acme"}}, 201)
	cust := e.client()
	tmp := ur.body["temporaryPassword"].(string)
	cust.expect("POST", "/api/v1/auth/login", map[string]string{"username": "cust", "password": tmp}, 200)
	cust.expect("POST", "/api/v1/auth/password", map[string]string{"currentPassword": tmp, "newPassword": "customer-password"}, 200)
	e.data.seen()
	cr := cust.expect("GET", "/api/v1/logs/unknown-senders", nil, 200)
	for _, q := range e.data.seen() {
		if !strings.HasPrefix(q, `tenant:in("acme") source:in("syslog")`) {
			t.Errorf("unscoped query: %s", q)
		}
	}
	for _, x := range cr.body["senders"].([]any) {
		if x.(map[string]any)["tenant"] != "acme" {
			t.Fatalf("foreign sender visible: %s", cr.raw)
		}
	}
	if n := len(cr.body["senders"].([]any)); n != 3 {
		t.Fatalf("restricted user: %d senders: %s", n, cr.raw)
	}
	cust.expect("GET", "/api/v1/settings/syslog", nil, 403)
	cust.expect("PUT", "/api/v1/settings/syslog", map[string]any{"tenantId": acme}, 403)

	// adding the sender as device makes it known
	a.expect("POST", "/api/v1/devices", map[string]any{"tenantId": acme, "name": "fw-new", "address": "10.0.0.9", "modules": "system",
		"snmpVersion": "2c", "enabled": true, "secret": map[string]string{"community": "s3cret"}}, 200)
	if strings.Contains(string(a.expect("GET", "/api/v1/logs/unknown-senders", nil, 200).raw), `"10.0.0.9"`) {
		t.Fatal("configured device still listed as unknown")
	}
	if !strings.Contains(central(), "replacement   = \"fw-new\"") {
		t.Fatal("new device not mapped by the central collector")
	}

	// deleting the tenant removes the default; unknown senders are without tenant again
	a.expect("DELETE", "/api/v1/tenants/"+itoa(other), nil, http.StatusNoContent)
	if strings.Contains(central(), defaultRule) {
		t.Fatal("default tenant of a deleted tenant still applied")
	}
	a.expect("PUT", "/api/v1/settings/syslog", map[string]any{"tenantId": acme}, http.StatusNoContent)
	a.expect("PUT", "/api/v1/settings/syslog", map[string]any{"tenantId": nil}, http.StatusNoContent)
	if s := a.expect("GET", "/api/v1/settings/syslog", nil, 200); s.body["centralTenantId"] != nil {
		t.Fatalf("default not removed: %s", s.raw)
	}
}
