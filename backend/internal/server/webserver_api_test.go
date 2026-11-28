// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"context"
	"math"
	"strings"
	"testing"
	"time"

	"ironwatch/internal/store"
)

func TestHostWeb(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a := e.adminClient()
	a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "acme", "name": "Acme"}, 201)
	a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "other", "name": "Other"}, 201)
	for _, h := range []store.HostRecord{{Tenant: "acme", Host: "web1", OS: "linux"}, {Tenant: "other", Host: "web9", OS: "linux"}} {
		h.LastSeen = time.Now()
		if err := e.st.UpsertHost(ctx, h); err != nil {
			t.Fatal(err)
		}
	}
	ur := a.expect("POST", "/api/v1/users", map[string]any{"username": "cust", "role": "operator", "tenants": []string{"acme"}}, 201)
	c := e.client()
	tmp := ur.body["temporaryPassword"].(string)
	c.expect("POST", "/api/v1/auth/login", map[string]string{"username": "cust", "password": tmp}, 200)
	c.expect("POST", "/api/v1/auth/password", map[string]string{"currentPassword": tmp, "newPassword": "customer-password"}, 200)

	hosts, _ := e.st.ListHosts(ctx)
	for _, h := range hosts {
		if h.Tenant != "acme" {
			c.expect("GET", "/api/v1/hosts/"+itoa(h.ID)+"/web", nil, 404)
			continue
		}
		e.data.seen()
		r := c.expect("GET", "/api/v1/hosts/"+itoa(h.ID)+"/web?range=6h", nil, 200)
		acc := r.body["access"].(map[string]any)
		if acc["total"] != 120.0 || acc["sentBytes"] != 204800.0 || acc["clients"] != 7.0 {
			t.Fatalf("totals: %s", r.raw)
		}
		cl := acc["classes"].(map[string]any)
		if cl["2xx"] != 100.0 || cl["4xx"] != 15.0 || cl["5xx"] != 5.0 || len(acc["statuses"].([]any)) != 3 {
			t.Fatalf("status classes: %s", r.raw)
		}
		top := acc["top"].(map[string]any)
		if p := top["paths"].([]any); len(p) != 1 || p[0].(map[string]any)["value"] != "/" || p[0].(map[string]any)["hits"] != 60.0 {
			t.Fatalf("top paths: %s", r.raw)
		}
		if len(acc["times"].([]any)) == 0 || len(acc["requests"].(map[string]any)["5xx"].([]any)) != len(acc["times"].([]any)) {
			t.Fatalf("request series: %s", r.raw)
		}
		if sv := r.body["servers"].([]any); len(sv) != 2 || sv[0].(map[string]any)["version"] != "Apache/2.4.71 (Debian)" || sv[0].(map[string]any)["uptimeSeconds"] != 3600.0 {
			t.Fatalf("servers: %s", r.raw)
		} else if px := sv[1].(map[string]any); px["type"] != "haproxy" || px["instance"] != "edge" || px["up"] != true || px["version"] != "3.2.25" ||
			math.Abs(px["uptimeSeconds"].(float64)-7200) > 5 {
			t.Fatalf("proxy: %v", px)
		}
		// servers behind the proxy, problems first
		if b := r.body["backends"].([]any); len(b) != 2 || b[0].(map[string]any)["server"] != "app2" || b[0].(map[string]any)["state"] != "down" ||
			b[1].(map[string]any)["state"] != "up" || b[1].(map[string]any)["backend"] != "app" {
			t.Fatalf("backends: %v", b)
		}
		if ch := r.body["charts"].([]any); len(ch) != 6 {
			t.Fatalf("charts: %s", r.raw)
		}
		// every query carries the tenant restriction and the system
		for _, q := range e.data.seen() {
			if !strings.Contains(q, `"^(acme)$"`) && !strings.HasPrefix(q, `tenant:in("acme") tenant:="acme" host:="web1" webserver:in(`) &&
				q != `{tenant="acme",host="web1"}` {
				t.Errorf("unscoped web query: %q", q)
			}
		}
		// the detail page shows the web server tab and a summary card
		d := c.expect("GET", "/api/v1/hosts/"+itoa(h.ID)+"/detail?range=1h", nil, 200)
		if d.body["webserver"] != true {
			t.Errorf("detail: webserver = %v", d.body["webserver"])
		}
		sum, _ := d.body["webSummary"].(map[string]any)
		if sum == nil || sum["requests"] != 120.0 || sum["errors5xx"] != 5.0 || sum["errors4xx"] != 15.0 || sum["clients"] != 7.0 || len(sum["servers"].([]any)) != 2 {
			t.Errorf("detail: webSummary = %s", d.raw)
		} else if px, _ := sum["proxy"].(map[string]any); px == nil || px["requests"] != 62.0 || px["errors5xx"] != 31.0 || px["connections"] != 3.0 ||
			px["servers"] != 2.0 || px["serversDown"] != 1.0 || len(px["backendsDown"].([]any)) != 0 {
			t.Errorf("detail: proxy summary = %v", sum["proxy"])
		}
		// Ironwatch's own status page requests are not counted
		for _, q := range e.data.seen() {
			if strings.Contains(q, "webserver:in(") && !strings.Contains(q, `-path:in("/server-status"`) {
				t.Errorf("status page requests counted: %q", q)
			}
		}
	}
}
