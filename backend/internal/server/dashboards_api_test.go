// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"ironwatch/internal/extensions"
)

func dashboardIDs(t *testing.T, r resp) []string {
	t.Helper()
	var out []string
	for _, d := range r.body["dashboards"].([]any) {
		out = append(out, d.(map[string]any)["title"].(string))
	}
	return out
}

func TestDashboardsRolesAndSharing(t *testing.T) {
	e := newEnv(t)
	a := e.adminClient()
	a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "acme", "name": "Acme"}, 201)
	a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "other", "name": "Other"}, 201)
	op := e.loginAs(a, "op", "operator", nil)
	op2 := e.loginAs(a, "op2", "operator", nil)
	viewer := e.loginAs(a, "view", "viewer", nil)
	acmeViewer := e.loginAs(a, "acme-view", "viewer", []string{"acme"})
	otherViewer := e.loginAs(a, "other-view", "viewer", []string{"other"})

	guided := map[string]any{"title": map[string]string{"en": ""}, "type": "chart", "width": 2,
		"guided": map[string]any{"metric": "cpu", "hosts": []string{"web1.example.org"}}}
	dash := map[string]any{"title": "Web servers", "panels": []any{guided}}

	// viewers look, they do not build
	viewer.expect("POST", "/api/v1/dashboards", dash, 403)
	if r := viewer.expect("GET", "/api/v1/dashboards", nil, 200); r.body["canCreate"] != false {
		t.Fatalf("viewer canCreate: %s", r.raw)
	}

	// invalid input
	op.expect("POST", "/api/v1/dashboards", map[string]any{"title": " "}, 422)
	op.expect("POST", "/api/v1/dashboards", map[string]any{"title": "x", "panels": []any{map[string]any{"type": "pie", "query": "up"}}}, 422)
	op.expect("POST", "/api/v1/dashboards", map[string]any{"title": "x", "panels": []any{map[string]any{"type": "stat"}}}, 422)
	op.expect("POST", "/api/v1/dashboards", map[string]any{"title": "x", "panels": []any{map[string]any{"type": "chart", "guided": map[string]any{"metric": "nope"}}}}, 422)
	op.expect("POST", "/api/v1/dashboards", map[string]any{"title": "x", "tenant": "missing"}, 422)

	// a guided panel gets its queries from the server, restricted to the chosen system
	r := op.expect("POST", "/api/v1/dashboards", dash, 201)
	id := itoa(int64(r.body["id"].(float64)))
	var panels []customPanel
	raw, _ := json.Marshal(r.body["panels"])
	if err := json.Unmarshal(raw, &panels); err != nil || len(panels) != 1 {
		t.Fatalf("panels: %s", raw)
	}
	p := panels[0]
	if p.Unit != "%" || p.Title.Get("en") != "CPU usage" || len(p.Series) != 1 || p.Series[0].Label != "host" ||
		!strings.Contains(p.Series[0].Query, `host=~"^(web1\\.example\\.org)$"`) || !strings.Contains(p.Series[0].Query, "[$window]") {
		t.Fatalf("guided panel: %+v", p)
	}

	// private: only the owner sees it – not other users, not even admins
	for _, c := range []*client{op2, viewer, a} {
		c.expect("GET", "/api/v1/dashboards/"+id, nil, 404)
		c.expect("GET", "/api/v1/dashboards/"+id+"/data", nil, 404)
		c.expect("GET", "/api/v1/dashboards/"+id+"/export", nil, 404)
		if slices.Contains(dashboardIDs(t, c.expect("GET", "/api/v1/dashboards", nil, 200)), "Web servers") {
			t.Fatal("private dashboard listed for another user")
		}
	}
	op.expect("GET", "/api/v1/dashboards/"+id+"/data", nil, 200)

	// shared with tenant acme: users who may see acme view it, only the owner and admins edit it
	dash["tenant"], dash["shared"] = "acme", true
	op.expect("PUT", "/api/v1/dashboards/"+id, dash, 200)
	for _, c := range []*client{viewer, acmeViewer, op2, a} {
		c.expect("GET", "/api/v1/dashboards/"+id, nil, 200)
	}
	otherViewer.expect("GET", "/api/v1/dashboards/"+id, nil, 404)
	otherViewer.expect("GET", "/api/v1/dashboards/"+id+"/data", nil, 404)
	if slices.Contains(dashboardIDs(t, otherViewer.expect("GET", "/api/v1/dashboards", nil, 200)), "Web servers") {
		t.Fatal("dashboard of acme listed for a user of another tenant")
	}
	if r := op2.expect("GET", "/api/v1/dashboards/"+id, nil, 200); r.body["canEdit"] != false {
		t.Fatalf("op2 canEdit: %s", r.raw)
	}
	op2.expect("PUT", "/api/v1/dashboards/"+id, dash, 403)
	op2.expect("DELETE", "/api/v1/dashboards/"+id, nil, 403)
	acmeViewer.expect("PUT", "/api/v1/dashboards/"+id, dash, 403)
	dash["title"] = "Web servers (admin)"
	if r := a.expect("PUT", "/api/v1/dashboards/"+id, dash, 200); r.body["ownerName"] != "op" {
		t.Fatalf("admin edit changed the owner: %s", r.raw)
	}

	// deleting the owner keeps shared dashboards, drops private ones
	priv := op.expect("POST", "/api/v1/dashboards", map[string]any{"title": "Mine", "panels": []any{}}, 201)
	users := a.expect("GET", "/api/v1/users", nil, 200)
	for _, u := range users.body["users"].([]any) {
		if u := u.(map[string]any); u["username"] == "op" {
			a.expect("DELETE", "/api/v1/users/"+itoa(int64(u["id"].(float64))), nil, 204)
		}
	}
	if r := a.expect("GET", "/api/v1/dashboards/"+id, nil, 200); r.body["ownerId"] != nil || r.body["canEdit"] != true {
		t.Fatalf("shared dashboard after deleting the owner: %s", r.raw)
	}
	if _, err := e.st.GetDashboard(context.Background(), int64(priv.body["id"].(float64))); err == nil {
		t.Fatal("private dashboard kept after deleting the owner")
	}
	// an admin editing the orphaned dashboard takes it over: it stays reachable when no longer shared
	dash["shared"] = false
	if r := a.expect("PUT", "/api/v1/dashboards/"+id, dash, 200); r.body["ownerId"] == nil || r.body["own"] != true {
		t.Fatalf("orphaned dashboard after an admin's edit: %s", r.raw)
	}
	a.expect("GET", "/api/v1/dashboards/"+id, nil, 200)
	viewer.expect("GET", "/api/v1/dashboards/"+id, nil, 404)
	a.expect("DELETE", "/api/v1/dashboards/"+id, nil, 204)
	a.expect("GET", "/api/v1/dashboards/"+id, nil, 404)
}

// TestDashboardsConfigHidden: users restricted to some tenants do not see the queries and chosen systems of
// dashboards others built (they may name systems of other tenants), only the data of their own tenants.
func TestDashboardsConfigHidden(t *testing.T) {
	e := newEnv(t)
	a := e.adminClient()
	a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "acme", "name": "Acme"}, 201)
	a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "other", "name": "Other"}, 201)
	op := e.loginAs(a, "op", "operator", nil)
	viewer := e.loginAs(a, "view", "viewer", nil)
	acmeViewer := e.loginAs(a, "acme-view", "viewer", []string{"acme"})
	acmeOp := e.loginAs(a, "acme-op", "operator", []string{"acme"})

	secret := `max(up{host="db.other.example.org"})`
	for _, tenant := range []string{"", "acme"} {
		r := op.expect("POST", "/api/v1/dashboards", map[string]any{"title": "Shared " + tenant, "tenant": tenant, "shared": true, "panels": []any{
			map[string]any{"type": "chart", "guided": map[string]any{"metric": "cpu", "hosts": []string{"db.other.example.org"}}},
			map[string]any{"title": "x", "type": "stat", "query": secret},
		}}, 201)
		id := itoa(int64(r.body["id"].(float64)))

		got := acmeViewer.expect("GET", "/api/v1/dashboards/"+id, nil, 200)
		if got.body["configHidden"] != true || strings.Contains(string(got.raw), "other.example.org") || len(got.body["panels"].([]any)) != 2 {
			t.Fatalf("tenant %q: configuration shown to a restricted user: %s", tenant, got.raw)
		}
		acmeViewer.expect("GET", "/api/v1/dashboards/"+id+"/export", nil, 403)
		acmeViewer.expect("GET", "/api/v1/dashboards/"+id+"/data", nil, 200)
		if r := acmeViewer.expect("GET", "/api/v1/dashboards", nil, 200); strings.Contains(string(r.raw), "other.example.org") {
			t.Fatalf("list: %s", r.raw)
		}

		// unrestricted users see the configuration
		for _, c := range []*client{viewer, a} {
			if r := c.expect("GET", "/api/v1/dashboards/"+id, nil, 200); r.body["configHidden"] != false || !strings.Contains(string(r.raw), "db.other.example.org") {
				t.Fatalf("configuration hidden from an unrestricted user: %s", r.raw)
			}
			c.expect("GET", "/api/v1/dashboards/"+id+"/export", nil, 200)
		}
	}

	// a restricted user sees the configuration of their own dashboards
	r := acmeOp.expect("POST", "/api/v1/dashboards", map[string]any{"title": "Mine", "panels": []any{map[string]any{"title": "x", "type": "stat", "query": "max(up)"}}}, 201)
	id := itoa(int64(r.body["id"].(float64)))
	if r := acmeOp.expect("GET", "/api/v1/dashboards/"+id, nil, 200); r.body["configHidden"] != false || !strings.Contains(string(r.raw), "max(up)") {
		t.Fatalf("own dashboard: %s", r.raw)
	}
	acmeOp.expect("GET", "/api/v1/dashboards/"+id+"/export", nil, 200)
}

// TestDashboardsTenantIsolation: whatever a panel queries, the data is restricted to the tenants of the user
// looking at it (VictoriaMetrics extra_filters on every series selector); see also TestDashboardFilterVictoriaMetrics.
func TestDashboardsTenantIsolation(t *testing.T) {
	e := newEnv(t)
	a := e.adminClient()
	a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "acme", "name": "Acme"}, 201)
	a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "other", "name": "Other"}, 201)
	cust := e.loginAs(a, "cust", "operator", []string{"acme"})
	otherOp := e.loginAs(a, "other-op", "operator", []string{"other"})

	// the editor offers only the user's own tenants
	if r := cust.expect("GET", "/api/v1/dashboards/meta", nil, 200); len(r.body["tenants"].([]any)) != 1 || r.body["allTenants"] != false {
		t.Fatalf("meta: %s", r.raw)
	}

	crafted := []any{
		map[string]any{"title": "x", "type": "stat", "query": `sum(up{tenant="other"})`},
		map[string]any{"title": "y", "type": "table", "query": `label_replace(up, "tenant", "acme", "tenant", ".*")`, "columns": []any{map[string]any{"label": "v", "field": "value"}}},
		map[string]any{"title": "z", "type": "chart", "series": []any{map[string]any{"query": `{__name__=~".+", tenant=~".*"}`}}},
	}
	// a restricted user cannot share with another tenant or with everybody
	cust.expect("POST", "/api/v1/dashboards", map[string]any{"title": "Leak", "tenant": "other", "panels": crafted}, 422)
	cust.expect("POST", "/api/v1/dashboards", map[string]any{"title": "Leak", "shared": true, "panels": crafted}, 422)
	cust.expect("POST", "/api/v1/dashboards/preview", map[string]any{"title": "Leak", "tenant": "other", "panels": crafted}, 422)

	r := cust.expect("POST", "/api/v1/dashboards", map[string]any{"title": "Leak", "panels": crafted}, 201)
	id := itoa(int64(r.body["id"].(float64)))
	e.data.seen()
	cust.expect("GET", "/api/v1/dashboards/"+id+"/data?range=1h", nil, 200)
	want := `{tenant=~"^(acme)$"}`
	if got := e.data.seen(); len(got) != 3 || slices.ContainsFunc(got, func(f string) bool { return f != want }) {
		t.Fatalf("filters %q, want %q for every panel", got, want)
	}
	cust.expect("POST", "/api/v1/dashboards/preview", map[string]any{"panels": crafted}, 200)
	if got := e.data.seen(); len(got) != 3 || slices.ContainsFunc(got, func(f string) bool { return f != want }) {
		t.Fatalf("preview filters %q", got)
	}

	// shared with acme: everyone looking at it sees only acme – an unrestricted admin, too
	r = cust.expect("PUT", "/api/v1/dashboards/"+id, map[string]any{"title": "Acme", "tenant": "acme", "shared": true, "panels": crafted}, 200)
	a.expect("GET", "/api/v1/dashboards/"+id+"/data", nil, 200)
	if got := e.data.seen(); len(got) != 3 || got[0] != `{tenant="acme"}` {
		t.Fatalf("admin filters %q", got)
	}
	otherOp.expect("GET", "/api/v1/dashboards/"+id+"/data", nil, 404)

	// the owner loses access to acme: the dashboard shows nothing
	users := a.expect("GET", "/api/v1/users", nil, 200)
	for _, u := range users.body["users"].([]any) {
		if u := u.(map[string]any); u["username"] == "cust" {
			a.expect("PATCH", "/api/v1/users/"+itoa(int64(u["id"].(float64))), map[string]any{"tenants": []string{"other"}}, 200)
		}
	}
	cust.expect("GET", "/api/v1/dashboards/"+id+"/data", nil, 200)
	if got := e.data.seen(); len(got) != 3 || got[0] != `{tenant="__none__"}` {
		t.Fatalf("filters after losing the tenant %q", got)
	}
}

func TestDashboardsExportImport(t *testing.T) {
	e := newEnv(t)
	a := e.adminClient()
	op := e.loginAs(a, "op", "operator", nil)
	viewer := e.loginAs(a, "view", "viewer", nil)
	dash := map[string]any{"title": "Fleet: overview", "shared": true, "panels": []any{
		map[string]any{"type": "stat", "guided": map[string]any{"metric": "memory", "agg": "max"}},
		map[string]any{"type": "table", "guided": map[string]any{"metric": "disk"}},
		map[string]any{"title": map[string]string{"en": "Requests", "de": "Anfragen"}, "type": "chart", "unit": "count",
			"series": []any{map[string]any{"name": "rate", "query": "sum(rate(http_requests_total[$window]))"}}},
	}}
	r := op.expect("POST", "/api/v1/dashboards", dash, 201)
	id := itoa(int64(r.body["id"].(float64)))

	// shared dashboards can be exported by everyone who sees them
	ex := viewer.expect("GET", "/api/v1/dashboards/"+id+"/export", nil, 200)
	if ct := ex.header.Get("Content-Type"); !strings.HasPrefix(ct, "application/yaml") ||
		!strings.Contains(ex.header.Get("Content-Disposition"), "dashboard-fleet-overview.yaml") {
		t.Fatalf("export headers: %v", ex.header)
	}
	y := string(ex.raw)
	if strings.Contains(y, "guided") || !strings.HasPrefix(strings.SplitN(y, "\n", 2)[1], "ironwatch: 1\nid: dashboard-fleet-overview\n") {
		t.Fatalf("export:\n%s", y)
	}
	man, err := extensions.Parse(ex.raw)
	if err != nil {
		t.Fatalf("exported package does not parse: %v\n%s", err, y)
	}
	if len(man.Dashboards) != 1 || len(man.Dashboards[0].Panels) != 3 || man.Dashboards[0].Panels[0].Query == "" ||
		man.Dashboards[0].Panels[2].Title.Get("de") != "Anfragen" {
		t.Fatalf("exported manifest: %+v", man.Dashboards)
	}

	// import: viewers cannot, operators get private copies
	viewer.expect("POST", "/api/v1/dashboards/import", ex.raw, 403)
	op.expect("POST", "/api/v1/dashboards/import", []byte("ironwatch: 1\nid: x\n"), 422)
	// titles are checked like in the editor, and the number of dashboards per package is limited
	blank := strings.Replace(string(ex.raw), "title:\n      en: 'Fleet: overview'", "title:\n      en: \"  \"", 1)
	if blank == string(ex.raw) {
		t.Fatalf("export layout changed:\n%s", ex.raw)
	}
	op.expect("POST", "/api/v1/dashboards/import", []byte(blank), 422)
	var many strings.Builder
	many.WriteString("ironwatch: 1\nid: many\nversion: 1.0.0\nname: Many\ndashboards:\n")
	for i := 0; i <= maxImportDashboards; i++ {
		fmt.Fprintf(&many, "  - {id: d%d, title: D%d, panels: [{title: Up, type: stat, query: \"count(up)\"}]}\n", i, i)
	}
	op.expect("POST", "/api/v1/dashboards/import", []byte(many.String()), 422)
	imp := op.expect("POST", "/api/v1/dashboards/import", ex.raw, 201)
	created := imp.body["dashboards"].([]any)
	if len(created) != 1 || created[0].(map[string]any)["title"] != "Fleet: overview" {
		t.Fatalf("import: %s", imp.raw)
	}
	nid := itoa(int64(created[0].(map[string]any)["id"].(float64)))
	got := op.expect("GET", "/api/v1/dashboards/"+nid, nil, 200)
	if got.body["shared"] != false || len(got.body["panels"].([]any)) != 3 {
		t.Fatalf("imported dashboard: %s", got.raw)
	}
	viewer.expect("GET", "/api/v1/dashboards/"+nid, nil, 404)

	// a package dashboard (catalog format) imports as well
	pkg, err := extensions.Parse([]byte(`ironwatch: 1
id: demo-dash
version: 1.0.0
name: Demo
dashboards:
  - id: d1
    title: {en: Demo, de: Demo-Übersicht}
    panels:
      - {title: Up, type: stat, query: "count(up == 1)"}
`))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pkg.YAML()
	if r := op.expect("POST", "/api/v1/dashboards/import", b, 201); r.body["deviceIgnored"] != false {
		t.Fatalf("import package: %s", r.raw)
	}
}

func TestCheckPanelsGuided(t *testing.T) {
	cases := []struct {
		typ, agg string
		hosts    []string
		check    func(p customPanel) bool
	}{
		{"chart", "", nil, func(p customPanel) bool {
			return p.Series[0].Label == "host" && !strings.Contains(p.Series[0].Query, "host=~")
		}},
		{"chart", "sum", []string{"a", "b"}, func(p customPanel) bool {
			return strings.HasPrefix(p.Series[0].Query, "sum(") && strings.Contains(p.Series[0].Query, `host=~"^(a|b)$"`) && p.Series[0].Name.Get("en") == "Network in"
		}},
		{"stat", "", nil, func(p customPanel) bool { return strings.HasPrefix(p.Query, "avg(") }},
		{"table", "", nil, func(p customPanel) bool { return len(p.Columns) == 3 && p.Columns[0].Field == "host" }},
		{"table", "max", nil, func(p customPanel) bool { return len(p.Columns) == 1 && p.Columns[0].Field == "value" }},
	}
	for _, c := range cases {
		panels := []customPanel{{Panel: extensions.Panel{Type: c.typ}, Guided: &guidedPanel{Metric: "net_in", Agg: c.agg, Hosts: c.hosts}}}
		if err := checkPanels("t", panels); err != nil || !c.check(panels[0]) {
			t.Errorf("%s/%s: %v %+v", c.typ, c.agg, err, panels[0].Panel)
		}
	}
	bad := []customPanel{{Panel: extensions.Panel{Type: "chart"}, Guided: &guidedPanel{Metric: "cpu", Agg: "median"}}}
	if checkPanels("t", bad) == nil {
		t.Error("unknown aggregation accepted")
	}
	long := []customPanel{{Panel: extensions.Panel{Type: "stat", Query: strings.Repeat("x", maxPanelQuery+1)}}}
	if checkPanels("t", long) == nil {
		t.Error("overlong query accepted")
	}
}
