// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"bytes"
	"context"
	"regexp"
	"strings"
	"testing"
	"time"

	"ironwatch/internal/store"
)

// newUserClient creates a user and returns a client logged in with its own password.
func newUserClient(t *testing.T, e *env, a *client, body map[string]any) *client {
	t.Helper()
	r := a.expect("POST", "/api/v1/users", body, 201)
	c := e.client()
	tmp := r.body["temporaryPassword"].(string)
	c.expect("POST", "/api/v1/auth/login", map[string]string{"username": body["username"].(string), "password": tmp}, 200)
	c.expect("POST", "/api/v1/auth/password", map[string]string{"currentPassword": tmp, "newPassword": "a-users-own-password"}, 200)
	return c
}

var pathParam = regexp.MustCompile(`\{[^}]+\}`)

// routePath turns a route pattern into a request: method and a path with placeholders filled in.
func routePath(pattern string) (string, string) {
	method, path, _ := strings.Cut(pattern, " ")
	return method, pathParam.ReplaceAllStringFunc(path, func(p string) string {
		if p == "{id}" {
			return "1"
		}
		return "x"
	})
}

// portalFixture sets up two tenants with systems, a device, checks, alerts, an incident and maintenance, and a
// customer of the first tenant. Strings that customers and the public must never see contain "secret" or name
// the other tenant.
type portalFixture struct {
	e        *env
	admin    *client
	customer *client
	alertID  int64
	incident int64
}

func newPortalFixture(t *testing.T) *portalFixture {
	t.Helper()
	e := newEnv(t)
	a := e.adminClient()
	ctx := context.Background()
	acme := a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "acme", "name": "Acme"}, 201).body["id"]
	other := a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "other", "name": "Other Corp"}, 201).body["id"]
	now := time.Now()
	for _, h := range []store.HostRecord{
		{Tenant: "acme", Site: "hq", Host: "db-internal-01", OS: "linux", LastSeen: now},
		{Tenant: "acme", Site: "hq", Host: "web-internal-02", OS: "linux", LastSeen: now},
		{Tenant: "other", Site: "dc", Host: "other-tenant-host", OS: "linux", LastSeen: now},
	} {
		if err := e.st.UpsertHost(ctx, h); err != nil {
			t.Fatal(err)
		}
	}
	a.expect("POST", "/api/v1/checks", map[string]any{"tenantId": acme, "name": "shop-check", "type": "http",
		"target": "https://secret-target.example.org/health", "enabled": true}, 200)
	a.expect("POST", "/api/v1/checks", map[string]any{"tenantId": other, "name": "other-tenant-check", "type": "http",
		"target": "https://other.example.org/", "enabled": true}, 200)
	if _, err := e.st.SaveDevice(ctx, store.Device{TenantID: int64(acme.(float64)), Name: "sw-core", Address: "192.0.2.77", Collector: "collector-hq",
		Site: "hq", Modules: "system", SNMPVersion: "2c", Enabled: true}); err != nil {
		t.Fatal(err)
	}

	// web-internal-02 is down (an incident), the other tenant has a problem too
	firing := now.Add(-10 * time.Minute)
	thr := 5.0
	id, err := e.st.InsertAlert(ctx, store.Alert{Fingerprint: "f1", RuleKind: ruleHostDown, Severity: "critical", Status: "firing", Tenant: "acme",
		Site: "hq", Host: "web-internal-02", StartedAt: firing, FiringAt: &firing, Threshold: &thr, Details: "secret alert details"})
	if err != nil {
		t.Fatal(err)
	}
	inc, err := e.st.CreateIncident(ctx, id, store.Incident{Tenant: "acme", Site: "hq", Host: "web-internal-02", StartedAt: firing})
	if err != nil || inc == 0 {
		t.Fatalf("incident: %d %v", inc, err)
	}
	if _, err := e.st.InsertAlert(ctx, store.Alert{Fingerprint: "f2", RuleKind: ruleHostDown, Severity: "critical", Status: "firing", Tenant: "other",
		Site: "dc", Host: "other-tenant-host", StartedAt: firing, FiringAt: &firing}); err != nil {
		t.Fatal(err)
	}
	// maintenance with an internal reason: planned for acme, active for the other tenant
	a.expect("POST", "/api/v1/maintenance", map[string]any{"tenant": "acme", "site": "hq", "reason": "secret maintenance reason",
		"startsAt": now.Add(24 * time.Hour), "endsAt": now.Add(26 * time.Hour)}, 201)
	a.expect("POST", "/api/v1/maintenance", map[string]any{"tenant": "other", "reason": "other tenant window", "durationMinutes": 60}, 201)

	c := newUserClient(t, e, a, map[string]any{"username": "cust", "role": "customer", "tenants": []string{"acme"}})
	return &portalFixture{e: e, admin: a, customer: c, alertID: id, incident: inc}
}

// Customers reach the portal, the reports and their own account, nothing else: every route for staff roles
// answers 403, whatever it is.
func TestCustomerRouteAccess(t *testing.T) {
	f := newPortalFixture(t)
	viewerClient := newUserClient(t, f.e, f.admin, map[string]any{"username": "view", "role": "viewer"})
	checked := 0
	for _, rt := range f.e.srv.routes {
		method, path := routePath(rt.pattern)
		switch rt.access {
		case viewer, operator, admin:
			if r := f.customer.call(method, path, nil); r.status != 403 || r.body["error"] != "forbidden" {
				t.Errorf("customer %s: %d %s", rt.pattern, r.status, r.raw)
			}
			checked++
			if rt.access == admin {
				if r := viewerClient.call(method, path, nil); r.status != 403 {
					t.Errorf("viewer %s: %d", rt.pattern, r.status)
				}
			}
		case portal, anyUser:
			if method != "GET" {
				continue // logout, password and 2FA changes: covered by their own tests
			}
			if r := f.customer.call(method, path, nil); r.status == 401 || r.body["error"] == "forbidden" {
				t.Errorf("customer %s: %d %s", rt.pattern, r.status, r.raw)
			}
		case public, internal:
		default:
			t.Errorf("%s: unknown access level %d", rt.pattern, rt.access)
		}
	}
	if checked < 100 {
		t.Fatalf("only %d routes checked", checked)
	}

	// the reports only for the customer's tenants
	f.customer.expect("GET", "/api/v1/reports/availability?tenant=other", nil, 404)
	r := f.customer.expect("GET", "/api/v1/reports/availability", nil, 200)
	if bytes.Contains(r.raw, []byte("other")) || !bytes.Contains(r.raw, []byte("acme")) {
		t.Fatalf("report scope: %s", r.raw)
	}
	f.customer.expect("GET", "/api/v1/reports/availability/pdf?tenant=other", nil, 404)
}

// A customer is always restricted to tenants, also through mistakes of an administrator.
func TestCustomerNeedsTenants(t *testing.T) {
	e := newEnv(t)
	a := e.adminClient()
	a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "acme", "name": "Acme"}, 201)
	for _, tenants := range []any{nil, []string{}} {
		if r := a.call("POST", "/api/v1/users", map[string]any{"username": "c1", "role": "customer", "tenants": tenants}); r.status != 422 || r.body["field"] != "tenants" {
			t.Fatalf("%v: %d %s", tenants, r.status, r.raw)
		}
	}
	v := a.expect("POST", "/api/v1/users", map[string]any{"username": "v1", "role": "viewer"}, 201).body["user"].(map[string]any)
	vid := itoa(int64(v["id"].(float64)))
	if r := a.call("PATCH", "/api/v1/users/"+vid, map[string]any{"role": "customer"}); r.status != 422 {
		t.Fatalf("viewer without tenants to customer: %d %s", r.status, r.raw)
	}
	a.expect("PATCH", "/api/v1/users/"+vid, map[string]any{"role": "customer", "tenants": []string{"acme"}}, 200)
	if r := a.call("PATCH", "/api/v1/users/"+vid, map[string]any{"tenants": nil}); r.status != 422 {
		t.Fatalf("customer to all tenants: %d %s", r.status, r.raw)
	}

	// defense in depth: a customer without tenants in the database sees nothing
	if sc := userScope(store.User{Role: store.RoleCustomer}); sc.all || len(sc.tenants) != 0 || sc.allows("acme") {
		t.Fatalf("scope %+v", sc)
	}

	// single sign-on: customer mappings need tenants, and never grant all of them
	if _, tenants, _ := mapGroups([]groupMapping{{Group: "cust", Role: store.RoleCustomer}}, []string{"cust"}); tenants == nil {
		t.Fatal("customer mapping granted all tenants")
	}
	if role, tenants, _ := mapGroups([]groupMapping{{Group: "cust", Role: store.RoleCustomer, Tenants: []string{"acme"}}, {Group: "staff", Role: store.RoleViewer}},
		[]string{"cust", "staff"}); role != store.RoleViewer || tenants != nil {
		t.Fatalf("viewer mapping: %s %v", role, tenants)
	}
}

func TestPortalOverview(t *testing.T) {
	f := newPortalFixture(t)
	c := f.customer

	// an operator writes a message for the customers
	if r := f.admin.call("PUT", "/api/v1/incidents/"+itoa(f.incident)+"/public-message", map[string]string{"message": strings.Repeat("x", 2001)}); r.status != 422 {
		t.Fatalf("long message: %d", r.status)
	}
	f.admin.expect("PUT", "/api/v1/incidents/"+itoa(f.incident)+"/public-message", map[string]string{"message": "We are restoring the web shop."}, 200)
	f.admin.expect("PUT", "/api/v1/incidents/999999/public-message", map[string]string{"message": "x"}, 404)
	op := newUserClient(t, f.e, f.admin, map[string]any{"username": "op-other", "role": "operator", "tenants": []string{"other"}})
	op.expect("PUT", "/api/v1/incidents/"+itoa(f.incident)+"/public-message", map[string]string{"message": "x"}, 404) // other tenant
	if list := f.admin.expect("GET", "/api/v1/alerts", nil, 200).body["open"].([]any); !strings.Contains(string(mustJSON(list)), "We are restoring") {
		t.Fatalf("alerts without message: %v", list)
	}

	r := c.expect("GET", "/api/v1/portal/overview", nil, 200)
	for _, leak := range []string{"other", "secret", "192.0.2.77", "collector-hq", "ackedBy", "details", "notifications"} {
		if bytes.Contains(r.raw, []byte(leak)) {
			t.Errorf("portal shows %q: %s", leak, r.raw)
		}
	}
	states := map[string]string{}
	for _, o := range r.body["objects"].([]any) {
		m := o.(map[string]any)
		states[m["kind"].(string)+"/"+m["name"].(string)] = m["state"].(string)
	}
	want := map[string]string{"system/db-internal-01": stateOperational, "system/web-internal-02": stateMajorOutage,
		"device/sw-core": stateOperational, "check/shop-check": stateOperational}
	if len(states) != len(want) {
		t.Fatalf("objects %v", states)
	}
	for k, v := range want {
		if states[k] != v {
			t.Errorf("%s: %s, want %s", k, states[k], v)
		}
	}
	inc := r.body["incidents"].([]any)
	if len(inc) != 1 || inc[0].(map[string]any)["message"] != "We are restoring the web shop." || len(inc[0].(map[string]any)["alerts"].([]any)) != 1 {
		t.Fatalf("incidents %v", inc)
	}
	if m := r.body["maintenance"].([]any); len(m) != 1 || m[0].(map[string]any)["state"] != "planned" {
		t.Fatalf("maintenance %v", m)
	}

	// staff see the portal too (e.g. to check what customers see), each with their own tenants
	if r := f.admin.expect("GET", "/api/v1/portal/overview", nil, 200); !bytes.Contains(r.raw, []byte("other-tenant-host")) {
		t.Fatalf("admin: %s", r.raw)
	}
}

func TestStatusPages(t *testing.T) {
	f := newPortalFixture(t)
	a := f.admin
	anon := f.e.client()

	// validation
	base := map[string]any{"tenant": "acme", "title": "Acme Status", "components": []map[string]any{
		{"name": "Web shop", "members": []map[string]string{{"kind": "system", "name": "web-internal-02"}, {"kind": "check", "name": "shop-check"}}},
		{"name": "Database", "members": []map[string]string{{"kind": "system", "name": "db-internal-01"}}},
	}}
	with := func(k string, v any) map[string]any {
		m := map[string]any{}
		for kk, vv := range base {
			m[kk] = vv
		}
		m[k] = v
		return m
	}
	for field, body := range map[string]map[string]any{
		"tenant":      with("tenant", "nope"),
		"title":       with("title", " "),
		"slug":        with("slug", "Bad Slug!"),
		"historyDays": with("historyDays", 91),
		"components":  with("components", []map[string]any{{"name": "Other", "members": []map[string]string{{"kind": "system", "name": "other-tenant-host"}}}}),
	} {
		if r := a.call("POST", "/api/v1/status-pages", body); r.status != 422 || r.body["field"] != field {
			t.Errorf("%s: %d %s", field, r.status, r.raw)
		}
	}
	for _, comps := range [][]map[string]any{
		{{"name": "X", "members": []map[string]string{}}},
		{{"name": "X", "members": []map[string]string{{"kind": "secret", "name": "db-internal-01"}}}},
		{{"name": "X", "members": []map[string]string{{"kind": "system", "name": "db-internal-01"}}}, {"name": "x", "members": []map[string]string{{"kind": "system", "name": "db-internal-01"}}}},
	} {
		if r := a.call("POST", "/api/v1/status-pages", with("components", comps)); r.status != 422 {
			t.Errorf("%v: %d", comps, r.status)
		}
	}

	// a new page is off and gets a random slug
	p := a.expect("POST", "/api/v1/status-pages", base, 201).body
	slug := p["slug"].(string)
	id := itoa(int64(p["id"].(float64)))
	if p["enabled"] != false || !randomSlug.MatchString(slug) || len(slug) < 22 || p["historyDays"] != float64(90) {
		t.Fatalf("%v", p)
	}
	anon.expect("GET", "/api/v1/public/status/"+slug, nil, 404)
	preview := a.expect("GET", "/api/v1/status-pages/"+id+"/preview", nil, 200)
	if preview.body["state"] != statePartialOutage {
		t.Fatalf("preview: %s", preview.raw)
	}

	// enabled: served without login, only public names and states
	a.expect("PUT", "/api/v1/status-pages/"+id, with("enabled", true), 200)
	f.admin.expect("PUT", "/api/v1/incidents/"+itoa(f.incident)+"/public-message", map[string]string{"message": "Shop is being restored."}, 200)
	r := anon.expect("GET", "/api/v1/public/status/"+slug, nil, 200)
	if cc := r.header.Get("Cache-Control"); !strings.HasPrefix(cc, "public") {
		t.Fatalf("cache-control %q", cc)
	}
	for _, leak := range []string{"internal", "acme", "Acme Corp", "other", "secret", "192.0.2.77", "sw-core", "shop-check", "collector", "hq",
		"host_down", "critical", "tenant", "\"site\"", "\"host\"", "reason"} {
		if bytes.Contains(r.raw, []byte(leak)) {
			t.Errorf("public page shows %q: %s", leak, r.raw)
		}
	}
	comps := r.body["components"].([]any)
	if len(comps) != 2 {
		t.Fatalf("components %v", comps)
	}
	web, db := comps[0].(map[string]any), comps[1].(map[string]any)
	if web["name"] != "Web shop" || web["state"] != statePartialOutage || db["state"] != stateOperational || len(web["days"].([]any)) != 90 {
		t.Fatalf("states: %v / %v", web, db)
	}
	if r.body["state"] != statePartialOutage {
		t.Fatalf("overall %v", r.body["state"])
	}
	inc := r.body["incidents"].([]any)
	if len(inc) != 1 || inc[0].(map[string]any)["message"] != "Shop is being restored." {
		t.Fatalf("incidents %v", inc)
	}
	if names := inc[0].(map[string]any)["components"].([]any); len(names) != 1 || names[0] != "Web shop" {
		t.Fatalf("incident components %v", names)
	}
	if m := r.body["maintenance"].([]any); len(m) != 1 || m[0].(map[string]any)["state"] != "planned" {
		t.Fatalf("maintenance %v", m)
	}

	// only selected components: a page without the shop shows neither it nor its incident
	only := a.expect("POST", "/api/v1/status-pages", map[string]any{"tenant": "acme", "title": "DB", "enabled": true, "slug": "acme-db",
		"historyDays": 0, "components": []map[string]any{{"name": "Database", "members": []map[string]string{{"kind": "system", "name": "db-internal-01"}}}}}, 201)
	r = anon.expect("GET", "/api/v1/public/status/acme-db", nil, 200)
	if bytes.Contains(r.raw, []byte("Web shop")) || bytes.Contains(r.raw, []byte("restored")) || r.body["state"] != stateOperational ||
		len(r.body["incidents"].([]any)) != 0 || len(r.body["components"].([]any)[0].(map[string]any)["days"].([]any)) != 0 {
		t.Fatalf("selected only: %s", r.raw)
	}
	if r := a.call("POST", "/api/v1/status-pages", with("slug", "assets")); r.status != 422 || r.body["field"] != "slug" {
		t.Fatalf("reserved slug: %d %s", r.status, r.raw)
	}
	if r := a.call("POST", "/api/v1/status-pages", with("slug", "acme-db")); r.status != 422 || r.body["field"] != "slug" {
		t.Fatalf("slug taken: %d %s", r.status, r.raw)
	}

	// changes show at once (the cache is cleared), disabling hides the page
	renamed := with("title", "Renamed")
	renamed["enabled"] = true
	a.expect("PUT", "/api/v1/status-pages/"+id, renamed, 200)
	if r := anon.expect("GET", "/api/v1/public/status/"+slug, nil, 200); r.body["title"] != "Renamed" {
		t.Fatalf("title %v", r.body["title"])
	}
	a.expect("PUT", "/api/v1/status-pages/"+id, with("enabled", false), 200)
	anon.expect("GET", "/api/v1/public/status/"+slug, nil, 404)
	a.expect("PUT", "/api/v1/status-pages/"+id, with("enabled", true), 200)

	// a new slug: the old address stops working
	rot := a.expect("POST", "/api/v1/status-pages/"+id+"/rotate-slug", nil, 200).body["slug"].(string)
	anon.expect("GET", "/api/v1/public/status/"+slug, nil, 404)
	anon.expect("GET", "/api/v1/public/status/"+rot, nil, 200)

	// logo
	anon.expect("GET", "/api/v1/public/status/"+rot+"/logo", nil, 404)
	if r := a.call("PUT", "/api/v1/status-pages/"+id+"/logo", []byte("not an image")); r.status != 422 {
		t.Fatalf("bad logo: %d", r.status)
	}
	if r := a.call("PUT", "/api/v1/status-pages/"+id+"/logo", []byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`)); r.status != 200 || r.body["hasLogo"] != true {
		t.Fatalf("logo: %d %s", r.status, r.raw)
	}
	lg := anon.expect("GET", "/api/v1/public/status/"+rot+"/logo", nil, 200)
	if lg.header.Get("Content-Type") != "image/svg+xml" || !strings.Contains(lg.header.Get("Content-Security-Policy"), "sandbox") {
		t.Fatalf("logo headers %v", lg.header)
	}

	// customers and viewers cannot manage pages
	f.customer.expect("GET", "/api/v1/status-pages", nil, 403)
	f.customer.expect("GET", "/api/v1/status-pages/"+id+"/preview", nil, 403)

	// unknown and malformed slugs look alike
	anon.expect("GET", "/api/v1/public/status/unknown-page", nil, 404)
	anon.expect("GET", "/api/v1/public/status/..", nil, 404)

	a.expect("DELETE", "/api/v1/status-pages/"+itoa(int64(only.body["id"].(float64))), nil, 204)
	anon.expect("GET", "/api/v1/public/status/acme-db", nil, 404)

	// rate limit per client address
	f.e.srv.publicLimit = newRateLimiter(2, time.Minute)
	anon.expect("GET", "/api/v1/public/status/"+rot, nil, 200)
	anon.expect("GET", "/api/v1/public/status/"+rot, nil, 200)
	if r := anon.call("GET", "/api/v1/public/status/"+rot, nil); r.status != 429 || r.header.Get("Retry-After") == "" {
		t.Fatalf("rate limit: %d", r.status)
	}
}

// Reports in the portal: no device addresses, check targets, operating systems, links to systems or maintenance
// reasons. JSON and PDF are built by the same function (buildReports), which removes them for customers.
func TestCustomerReportsRedacted(t *testing.T) {
	f := newPortalFixture(t)
	now := time.Now()
	q := "/api/v1/reports/availability?period=custom&tenant=acme&from=" + now.AddDate(0, 0, -2).Format("2006-01-02") + "&to=" + now.AddDate(0, 0, 3).Format("2006-01-02")
	secrets := []string{"secret maintenance reason", "secret-target", "192.0.2.77", "linux", "hostId", "http "}
	staff := f.admin.expect("GET", q, nil, 200)
	for _, s := range secrets {
		if !bytes.Contains(staff.raw, []byte(s)) {
			t.Fatalf("staff report lacks %q (test data broken): %s", s, staff.raw)
		}
	}
	cust := f.customer.expect("GET", q, nil, 200)
	for _, s := range secrets {
		if bytes.Contains(cust.raw, []byte(s)) {
			t.Errorf("customer report shows %q: %s", s, cust.raw)
		}
	}
	if !bytes.Contains(cust.raw, []byte("shop-check")) || !bytes.Contains(cust.raw, []byte("db-internal-01")) || !bytes.Contains(cust.raw, []byte(`"maintenance":[{`)) {
		t.Fatalf("customer report incomplete: %s", cust.raw)
	}
	if pdf := f.customer.call("GET", strings.Replace(q, "availability?", "availability/pdf?", 1), nil); pdf.status != 200 || !bytes.HasPrefix(pdf.raw, []byte("%PDF-")) {
		t.Fatalf("pdf: %d", pdf.status)
	}
}

// Only availability counts for customers and the public: other alerts (vulnerabilities, instances with addresses …)
// change no state, appear on no status page and are shown in the portal without rule, subject or value.
func TestPortalAndStatusOnlyAvailability(t *testing.T) {
	f := newPortalFixture(t)
	ctx := context.Background()
	now := time.Now()
	v := 9.8
	ins := func(fp, kind, sev, host, subject string) int64 {
		id, err := f.e.st.InsertAlert(ctx, store.Alert{Fingerprint: fp, RuleKind: kind, Severity: sev, Status: "firing", Tenant: "acme",
			Site: "hq", Host: host, Subject: subject, Value: &v, StartedAt: now, FiringAt: &now})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	vuln := ins("v1", "vuln_exploited", "critical", "db-internal-01", "CVE-2026-0001 libexample")
	if _, err := f.e.st.CreateIncident(ctx, vuln, store.Incident{Tenant: "acme", Site: "hq", Host: "db-internal-01", StartedAt: now}); err != nil {
		t.Fatal(err)
	}
	ins("p1", "proxy_backend_down", "warning", "sw-core", "pool/10.9.8.7:8443")
	ins("c1", "check_failed", "critical", "collector-hq", "shop-check")

	r := f.customer.expect("GET", "/api/v1/portal/overview", nil, 200)
	for _, leak := range []string{"CVE-2026", "libexample", "10.9.8.7", "collector-hq", "vuln_exploited", "proxy_backend_down", "9.8", `"value"`} {
		if bytes.Contains(r.raw, []byte(leak)) {
			t.Errorf("portal shows %q: %s", leak, r.raw)
		}
	}
	states := map[string]string{}
	for _, o := range r.body["objects"].([]any) {
		m := o.(map[string]any)
		states[m["name"].(string)] = m["state"].(string)
	}
	if states["db-internal-01"] != stateOperational || states["sw-core"] != stateDegraded || states["shop-check"] != stateMajorOutage {
		t.Fatalf("states %v", states)
	}
	kinds := map[string]int{}
	for _, inc := range r.body["incidents"].([]any) {
		for _, a := range inc.(map[string]any)["alerts"].([]any) {
			m := a.(map[string]any)
			kinds[m["ruleKind"].(string)]++
			if m["ruleKind"] == "other" && m["subject"] != "" {
				t.Errorf("other alert with subject: %v", m)
			}
			if m["ruleKind"] == "check_failed" && (m["subject"] != "shop-check" || m["host"] != "") {
				t.Errorf("check alert: %v", m)
			}
		}
	}
	if kinds["other"] != 2 || kinds["check_failed"] != 1 || kinds["host_down"] != 1 {
		t.Fatalf("alert kinds %v", kinds)
	}

	// the database with an exploited vulnerability is operational on the status page, its incident not listed
	f.admin.expect("POST", "/api/v1/status-pages", map[string]any{"tenant": "acme", "title": "DB", "enabled": true, "slug": "acme-db",
		"components": []map[string]any{{"name": "Database", "members": []map[string]string{{"kind": "system", "name": "db-internal-01"}}},
			{"name": "Network", "members": []map[string]string{{"kind": "device", "name": "sw-core"}}}}}, 201)
	p := f.e.client().expect("GET", "/api/v1/public/status/acme-db", nil, 200)
	if bytes.Contains(p.raw, []byte("CVE")) || len(p.body["incidents"].([]any)) != 0 {
		t.Fatalf("status page: %s", p.raw)
	}
	comps := p.body["components"].([]any)
	if comps[0].(map[string]any)["state"] != stateOperational || comps[1].(map[string]any)["state"] != stateDegraded {
		t.Fatalf("components %v", comps)
	}
}

// Single sign-on: the tenants come only from the mappings with the winning role.
func TestMapGroupsWinningRoleTenants(t *testing.T) {
	ms := []groupMapping{
		{Group: oidcAnyGroup, Role: store.RoleCustomer, Tenants: []string{"x"}},
		{Group: "staff-a", Role: store.RoleViewer, Tenants: []string{"a"}},
		{Group: "ops-b", Role: store.RoleOperator, Tenants: []string{"b"}},
		{Group: "view-all", Role: store.RoleViewer},
	}
	for _, c := range []struct {
		groups  []string
		role    store.Role
		tenants []string // nil = all
	}{
		{nil, store.RoleCustomer, []string{"x"}},
		{[]string{"staff-a"}, store.RoleViewer, []string{"a"}}, // not viewer of x
		{[]string{"staff-a", "ops-b"}, store.RoleOperator, []string{"b"}},
		{[]string{"staff-a", "view-all"}, store.RoleViewer, nil},
		{[]string{"view-all", "ops-b"}, store.RoleOperator, []string{"b"}},
	} {
		role, tenants, ok := mapGroups(ms, c.groups)
		if !ok || role != c.role || (tenants == nil) != (c.tenants == nil) || strings.Join(tenants, ",") != strings.Join(c.tenants, ",") {
			t.Errorf("%v: %s %v, want %s %v", c.groups, role, tenants, c.role, c.tenants)
		}
	}
}

func TestRateLimiter(t *testing.T) {
	now := time.Unix(1000, 0)
	l := newRateLimiter(2, time.Minute)
	l.now = func() time.Time { return now }
	l.maxKeys = 3
	if !l.allow("a") || !l.allow("a") || l.allow("a") {
		t.Fatal("limit")
	}
	now = now.Add(time.Minute)
	if !l.allow("a") {
		t.Fatal("new window")
	}
	for _, k := range []string{"b", "c", "d", "e"} {
		l.allow(k)
	}
	if len(l.hits) != 3 || l.order.Len() != 3 {
		t.Fatalf("keys %d/%d", len(l.hits), l.order.Len())
	}
	if _, ok := l.hits["a"]; ok {
		t.Fatal("least recently seen key kept")
	}
	if rateKey("2001:db8:1:2:aaaa::1") != rateKey("2001:db8:1:2:bbbb::2") || rateKey("2001:db8:1:3::1") == rateKey("2001:db8:1:2::1") {
		t.Fatal("IPv6 not bucketed by /64")
	}
	if rateKey("::ffff:192.0.2.1") != "192.0.2.1" || rateKey("192.0.2.1") == rateKey("192.0.2.2") {
		t.Fatal("IPv4 keys")
	}
}

func TestStatusCacheGeneration(t *testing.T) {
	var c statusCache
	now := time.Now()
	gen := c.generation()
	c.clear() // a page was changed while it was being rendered
	c.put("p", []byte("old"), now, gen)
	if _, ok := c.get("p", now); ok {
		t.Fatal("outdated page cached")
	}
	c.put("p", []byte("new"), now, c.generation())
	if b, ok := c.get("p", now); !ok || string(b) != "new" {
		t.Fatal("current page not cached")
	}
}
