// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"ironwatch/internal/reports"
	"ironwatch/internal/store"
	"ironwatch/internal/testdb"
)

// loginAs creates a user with the given role and tenant restriction and returns a logged-in client.
func (e *env) loginAs(admin *client, name, role string, tenants []string) *client {
	e.t.Helper()
	body := map[string]any{"username": name, "role": role}
	if tenants != nil {
		body["tenants"] = tenants
	}
	r := admin.expect("POST", "/api/v1/users", body, 201)
	c := e.client()
	pw := r.body["temporaryPassword"].(string)
	c.expect("POST", "/api/v1/auth/login", map[string]string{"username": name, "password": pw}, 200)
	c.expect("POST", "/api/v1/auth/password", map[string]string{"currentPassword": pw, "newPassword": name + "-own-password"}, 200)
	return c
}

func TestReportsAPIAndTenantIsolation(t *testing.T) {
	e, dbURL := newEnvWithURL(t)
	a := e.adminClient()
	ctx := context.Background()
	a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "acme", "name": "Acme"}, 201)
	a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "other", "name": "Other Corp"}, 201)
	now := time.Now()
	for _, h := range []store.HostRecord{{Tenant: "acme", Site: "hq", Host: "srv-acme", LastSeen: now}, {Tenant: "other", Host: "srv-secret", LastSeen: now}} {
		if err := e.st.UpsertHost(ctx, h); err != nil {
			t.Fatal(err)
		}
	}
	testdb.Exec(t, dbURL, `UPDATE hosts SET first_seen = now() - interval '120 days'`)

	// one outage per tenant in the previous month
	loc := e.srv.reportLocation(ctx)
	from, to := reports.PreviousMonth(now, loc)
	outage := func(tenant, host string, start time.Time, d time.Duration) {
		t.Helper()
		id, err := e.st.InsertAlert(ctx, store.Alert{Fingerprint: "host_down|" + tenant + "|" + host, RuleKind: "host_down", Severity: "critical",
			Status: "firing", Tenant: tenant, Host: host, StartedAt: start, FiringAt: &start, LastSeenAt: start})
		if err != nil {
			t.Fatal(err)
		}
		if err := e.st.ResolveAlert(ctx, id, start.Add(d)); err != nil {
			t.Fatal(err)
		}
	}
	outage("acme", "srv-acme", from.Add(48*time.Hour), time.Hour)
	outage("other", "srv-secret", from.Add(72*time.Hour), 2*time.Hour)

	// an admin sees all tenants
	r := a.expect("GET", "/api/v1/reports/availability", nil, 200)
	var all struct {
		From    time.Time        `json:"from"`
		To      time.Time        `json:"to"`
		Tenants []reportTenant   `json:"tenants"`
		Reports []reports.Report `json:"reports"`
	}
	if err := json.Unmarshal(r.raw, &all); err != nil {
		t.Fatal(err)
	}
	if !all.From.Equal(from) || !all.To.Equal(to) || len(all.Tenants) != 2 || len(all.Reports) != 2 {
		t.Fatalf("admin report: %s", r.raw)
	}
	for _, rep := range all.Reports {
		if len(rep.Systems) != 1 || len(rep.Incidents) != 1 || rep.SLATarget != store.DefaultSLATarget || rep.Availability == nil {
			t.Fatalf("report %s: %+v", rep.Tenant, rep)
		}
	}

	// a viewer restricted to acme never sees anything of the other tenant
	v := e.loginAs(a, "acme-viewer", "viewer", []string{"acme"})
	for _, path := range []string{"/api/v1/reports/availability", "/api/v1/reports/availability?tenant=acme",
		"/api/v1/reports/availability?period=this-month", "/api/v1/reports/availability?period=custom&from=" + from.Format("2006-01-02") + "&to=" + from.AddDate(0, 0, 20).Format("2006-01-02")} {
		r := v.expect("GET", path, nil, 200)
		if bytes.Contains(r.raw, []byte("other")) || bytes.Contains(r.raw, []byte("srv-secret")) || bytes.Contains(r.raw, []byte("Other Corp")) {
			t.Fatalf("%s leaks another tenant: %s", path, r.raw)
		}
		if list := r.body["reports"].([]any); len(list) != 1 || list[0].(map[string]any)["tenant"] != "acme" {
			t.Fatalf("%s: %s", path, r.raw)
		}
	}
	// a foreign tenant is answered like an unknown one, also for the PDF
	v.expect("GET", "/api/v1/reports/availability?tenant=other", nil, 404)
	v.expect("GET", "/api/v1/reports/availability?tenant=nope", nil, 404)
	v.expect("GET", "/api/v1/reports/availability/pdf?tenant=other", nil, 404)
	pdf := v.expect("GET", "/api/v1/reports/availability/pdf?lang=de", nil, 200)
	if !bytes.HasPrefix(pdf.raw, []byte("%PDF-")) || pdf.header.Get("Content-Type") != "application/pdf" ||
		!strings.Contains(pdf.header.Get("Content-Disposition"), "availability-all-"+from.Format("2006-01-02")) {
		t.Fatalf("pdf: %v %.40q", pdf.header, pdf.raw)
	}
	a.expect("GET", "/api/v1/reports/availability/pdf?tenant=other&lang=en", nil, 200)

	// a user restricted to no tenant gets empty reports
	none := e.loginAs(a, "nobody", "viewer", []string{})
	if r := none.expect("GET", "/api/v1/reports/availability", nil, 200); len(r.body["reports"].([]any)) != 0 || len(r.body["tenants"].([]any)) != 0 {
		t.Fatalf("no tenants: %s", r.raw)
	}

	// invalid periods
	for q, field := range map[string]string{"period=weekly": "period", "period=custom&from=2026-01-10&to=2026-01-01": "to", "period=custom": "from"} {
		if r := v.call("GET", "/api/v1/reports/availability?"+q, nil); r.status != 422 || r.body["field"] != field {
			t.Fatalf("%s: %d %s", q, r.status, r.raw)
		}
	}

	// report settings: admins only
	v.expect("GET", "/api/v1/report-settings", nil, 403)
	op := e.loginAs(a, "op", "operator", nil)
	op.expect("PUT", "/api/v1/report-settings/1", map[string]any{"slaTarget": 99}, 403)
	op.expect("POST", "/api/v1/report-settings/1/send", nil, 403)

	settings := a.expect("GET", "/api/v1/report-settings", nil, 200).body["settings"].([]any)
	if len(settings) != 2 {
		t.Fatalf("settings: %v", settings)
	}
	var acmeID int64
	for _, s := range settings {
		m := s.(map[string]any)
		if m["tenant"] == "acme" {
			acmeID = int64(m["tenantId"].(float64))
		}
		if m["slaTarget"] != store.DefaultSLATarget || m["enabled"] != false {
			t.Fatalf("defaults: %v", m)
		}
	}
	mailCh := a.expect("POST", "/api/v1/notification-channels", map[string]any{"name": "Mail", "type": "email", "minSeverity": "critical", "locale": "de",
		"config": map[string]any{"host": "127.0.0.1", "port": 1, "security": "none", "from": "a@msp.example", "to": []string{"noc@msp.example"}}}, 201)
	ntfyCh := a.expect("POST", "/api/v1/notification-channels", map[string]any{"name": "Push", "type": "ntfy", "minSeverity": "critical", "locale": "de",
		"config": map[string]any{"topic": "reports"}}, 201)
	mailID, ntfyID := int64(mailCh.body["id"].(float64)), int64(ntfyCh.body["id"].(float64))
	path := "/api/v1/report-settings/" + itoa(acmeID)
	for field, body := range map[string]map[string]any{
		"slaTarget":  {"slaTarget": 0},
		"locale":     {"slaTarget": 99.5, "locale": "fr"},
		"channelId":  {"slaTarget": 99.5, "enabled": true},
		"recipients": {"slaTarget": 99.5, "channelId": mailID, "recipients": []string{"not-an-address"}},
	} {
		if r := a.call("PUT", path, body); r.status != 422 || r.body["field"] != field {
			t.Fatalf("%s: %d %s", field, r.status, r.raw)
		}
	}
	if r := a.call("PUT", path, map[string]any{"slaTarget": 99.5, "enabled": true, "channelId": ntfyID}); r.body["field"] != "channelId" {
		t.Fatalf("non-mail channel: %s", r.raw)
	}
	a.expect("PUT", "/api/v1/report-settings/999999", map[string]any{"slaTarget": 99}, 404)
	saved := a.expect("PUT", path, map[string]any{"slaTarget": 99.5, "enabled": true, "channelId": mailID,
		"recipients": []string{" boss@acme.example ", ""}, "locale": "en"}, 200)
	if saved.body["enabledSince"] == nil || saved.body["recipients"].([]any)[0] != "boss@acme.example" {
		t.Fatalf("saved: %s", saved.raw)
	}
	// the target is part of the report
	r = v.expect("GET", "/api/v1/reports/availability?tenant=acme", nil, 200)
	if rep := r.body["reports"].([]any)[0].(map[string]any); rep["slaTarget"] != 99.5 {
		t.Fatalf("target: %v", rep["slaTarget"])
	}
	// sending fails (nobody listens on port 1) and is logged
	if r := a.call("POST", path+"/send", nil); r.status != 502 || r.body["error"] != "report_send_failed" {
		t.Fatalf("send: %d %s", r.status, r.raw)
	}
	audit := a.expect("GET", "/api/v1/audit", nil, 200)
	for _, action := range []string{"report.settings_updated", "report.send_failed"} {
		if !containsAction(audit.body, action) {
			t.Fatalf("audit %s missing: %s", action, audit.raw)
		}
	}
	// deleting the channel keeps the settings (without channel)
	a.expect("DELETE", "/api/v1/notification-channels/"+itoa(mailID), nil, 204)
	if s, err := e.st.ReportSettingsFor(ctx, acmeID); err != nil || s.ChannelID != nil || s.SLATarget != 99.5 {
		t.Fatalf("after channel removal: %+v %v", s, err)
	}
}
