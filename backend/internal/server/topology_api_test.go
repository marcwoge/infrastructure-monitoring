// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"ironwatch/internal/store"
	"ironwatch/internal/topology"
)

type topologyResp struct {
	Nodes       []topology.Node       `json:"nodes"`
	Edges       []topology.Edge       `json:"edges"`
	Suggestions []topology.Suggestion `json:"suggestions"`
	Walks       []topologyWalkView    `json:"walks"`
}

func getTopology(t *testing.T, c *client) (topologyResp, string) {
	t.Helper()
	r := c.expect("GET", "/api/v1/topology", nil, 200)
	var out topologyResp
	if err := json.Unmarshal(r.raw, &out); err != nil {
		t.Fatal(err)
	}
	return out, string(r.raw)
}

func TestTopologyAPI(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a := e.adminClient()
	acme := int64(a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "acme", "name": "Acme"}, 201).body["id"].(float64))
	other := int64(a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "other", "name": "Other"}, 201).body["id"].(float64))
	token := a.expect("POST", "/api/v1/agent-tokens", map[string]any{"tenantId": acme, "name": "site", "kind": "collector"}, 201).body["token"].(string)
	otherToken := a.expect("POST", "/api/v1/agent-tokens", map[string]any{"tenantId": other, "name": "x", "kind": "collector"}, 201).body["token"].(string)
	for _, c := range []struct{ token, id string }{{token, "collector-hq"}, {otherToken, "collector-other"}} {
		if st, _ := agentCall(t, e, c.token, "GET", "/agent/module?role=collector&site=hq&id="+c.id, nil); st != 200 {
			t.Fatalf("collector registration: %d", st)
		}
	}
	now := time.Now()
	for _, h := range []store.HostRecord{
		{Tenant: "acme", Host: "sw-core", Site: "hq", OS: "network", LastSeen: now},
		{Tenant: "acme", Host: "web1", Site: "hq", OS: "linux", LastSeen: now},
		{Tenant: "other", Host: "srv-secret", Site: "dc", OS: "linux", LastSeen: now},
		{Tenant: "other", Host: "sw-other", Site: "dc", OS: "network", LastSeen: now},
	} {
		if err := e.st.UpsertHost(ctx, h); err != nil {
			t.Fatal(err)
		}
	}
	dev := int64(a.expect("POST", "/api/v1/devices", map[string]any{"tenantId": acme, "name": "sw-core", "address": "192.0.2.2", "collector": "collector-hq",
		"site": "hq", "modules": "system", "snmpVersion": "2c", "enabled": true, "secret": map[string]string{"community": "topo-secret"}}, 200).body["id"].(float64))
	otherDev := int64(a.expect("POST", "/api/v1/devices", map[string]any{"tenantId": other, "name": "sw-other", "address": "198.51.100.2", "collector": "collector-other",
		"site": "dc", "modules": "system", "snmpVersion": "2c", "enabled": true, "secret": map[string]string{"community": "other-secret"}}, 200).body["id"].(float64))

	// the site collector gets its own device with the credentials, once per interval; other collectors get nothing of it
	claim := func(tok, collector string) topology.Job {
		st, raw := agentCall(t, e, tok, "POST", "/agent/topology/claim?id="+collector, nil)
		if st != 200 {
			t.Fatalf("claim %s: %d %s", collector, st, raw)
		}
		var j topology.Job
		_ = json.Unmarshal(raw, &j)
		return j
	}
	job := claim(token, "collector-hq")
	if len(job.Targets) != 1 || job.Targets[0].Device != dev || job.Targets[0].SNMP.Community != "topo-secret" || job.Targets[0].Address != "192.0.2.2" {
		t.Fatalf("job: %+v", job)
	}
	if j := claim(token, "collector-hq"); len(j.Targets) != 0 {
		t.Fatalf("handed out twice: %+v", j)
	}
	if j := claim(otherToken, "collector-other"); len(j.Targets) != 1 || j.Targets[0].Device != otherDev {
		t.Fatalf("other collector: %+v", j)
	}
	if st, _ := agentCall(t, e, "iw_"+strings.Repeat("0", 48), "POST", "/agent/topology/claim?id=collector-hq", nil); st != 401 {
		t.Fatalf("bad token: %d", st)
	}

	// reports: only for the collector's own devices
	rep := topology.Report{Results: []topology.Result{{Device: dev, Neighbors: []topology.Neighbor{
		{Protocol: "lldp", LocalPort: "ge-0/0/3", SysName: "web1.example.org", PortDesc: "eno1", MgmtAddr: "192.0.2.10"},
		{Protocol: "lldp", LocalPort: "ge-0/0/9", SysName: "printer-3", SysDescr: strings.Repeat("x", 2000)},
		{Protocol: "bogus", SysName: "ignored"},
	}}}}
	if st, raw := agentCall(t, e, token, "POST", "/agent/topology/report?id=collector-hq", rep); st != 204 {
		t.Fatalf("report: %d %s", st, raw)
	}
	// the other tenant's collector cannot write neighbours for acme's switch
	forged := topology.Report{Results: []topology.Result{{Device: dev, Neighbors: []topology.Neighbor{{Protocol: "lldp", SysName: "forged-node"}}}}}
	if st, _ := agentCall(t, e, otherToken, "POST", "/agent/topology/report?id=collector-other", forged); st != 204 {
		t.Fatalf("forged report: %d", st)
	}
	if st, _ := agentCall(t, e, otherToken, "POST", "/agent/topology/report?id=collector-other", topology.Report{Results: []topology.Result{{Device: otherDev,
		Neighbors: []topology.Neighbor{{Protocol: "cdp", LocalPort: "Gi0/1", SysName: "srv-secret", PortID: "eth0"}}}}}); st != 204 {
		t.Fatal("other report")
	}

	g, raw := getTopology(t, a)
	web1, core := topology.SystemID("acme", "web1"), topology.SystemID("acme", "sw-core")
	var link *topology.Edge
	for i, ed := range g.Edges {
		if (ed.From == core && ed.To == web1) || (ed.From == web1 && ed.To == core) {
			link = &g.Edges[i]
		}
	}
	if link == nil || link.Sources[0] != "lldp" || strings.Contains(raw, "forged-node") || strings.Contains(raw, "ignored") || strings.Contains(raw, strings.Repeat("x", 513)) {
		t.Fatalf("map: %s", raw)
	}
	if len(g.Suggestions) != 2 || g.Suggestions[0].ChildID != topology.SystemID("acme", "web1") && g.Suggestions[1].ChildID != topology.SystemID("acme", "web1") {
		t.Fatalf("suggestions: %+v", g.Suggestions)
	}
	if strings.Contains(raw, "topo-secret") || len(g.Walks) != 2 {
		t.Fatalf("walks: %s", raw)
	}

	// links drawn by hand: an admin may link across tenants
	a.expect("POST", "/api/v1/topology/links", map[string]any{"a": map[string]string{"tenant": "acme", "host": "web1"},
		"b": map[string]string{"tenant": "other", "host": "srv-secret"}, "label": "cross-connect secret-label"}, 200)

	// a user restricted to acme: acme's map, the other tenant only as an anonymous node
	op := e.loginAs(a, "acme-op", "operator", []string{"acme"})
	g, raw = getTopology(t, op)
	for _, leak := range []string{"srv-secret", "sw-other", "secret-label", `"other"`, "sys:other"} {
		if strings.Contains(raw, leak) {
			t.Fatalf("%q visible to acme: %s", leak, raw)
		}
	}
	ext := 0
	for _, n := range g.Nodes {
		if n.Kind == topology.KindExternal {
			ext++
		}
	}
	if ext != 1 || len(g.Walks) != 1 {
		t.Fatalf("external nodes %d, walks %d: %s", ext, len(g.Walks), raw)
	}
	// acme cannot link to, pin or dismiss the other tenant's systems
	if r := op.call("POST", "/api/v1/topology/links", map[string]any{"a": map[string]string{"tenant": "acme", "host": "web1"},
		"b": map[string]string{"tenant": "other", "host": "srv-secret"}}); r.body["field"] != "b" {
		t.Fatalf("cross-tenant link by a restricted user: %s", r.raw)
	}
	if r := op.call("PUT", "/api/v1/topology/positions", map[string]any{"pin": []map[string]any{{"node": "sys:other/srv-secret", "x": 1, "y": 2}}}); r.body["field"] != "pin" {
		t.Fatalf("pin of another tenant's node: %s", r.raw)
	}
	op.expect("POST", "/api/v1/topology/suggestions/dismiss", map[string]string{"child": web1, "parent": core}, 403) // administrators only
	id := int64(op.expect("POST", "/api/v1/topology/links", map[string]any{"a": map[string]string{"tenant": "acme", "host": "web1"},
		"b": map[string]string{"tenant": "acme", "host": "sw-core"}, "label": "backup path"}, 200).body["id"].(float64))
	op.expect("PUT", "/api/v1/topology/positions", map[string]any{"pin": []map[string]any{{"node": web1, "x": 120.04, "y": -40}, {"node": "nb:acme/printer-3", "x": 5, "y": 5}}}, 204)
	g, _ = getTopology(t, op)
	for _, n := range g.Nodes {
		if n.ID == web1 && (n.X == nil || *n.X != 120 || *n.Y != -40) {
			t.Fatalf("pinned: %+v", n)
		}
	}
	op.expect("PUT", "/api/v1/topology/positions", map[string]any{"unpin": []string{web1}}, 204)
	g, _ = getTopology(t, op)
	for _, n := range g.Nodes {
		if n.ID == web1 && n.X != nil {
			t.Fatalf("still pinned: %+v", n)
		}
	}

	// the other tenant sees neither acme's systems nor the link label; it cannot delete acme's links
	oview := e.loginAs(a, "other-view", "viewer", []string{"other"})
	_, raw = getTopology(t, oview)
	for _, leak := range []string{"web1", "sw-core", "printer-3", "secret-label", "acme"} {
		if strings.Contains(raw, leak) {
			t.Fatalf("%q visible to other: %s", leak, raw)
		}
	}
	oop := e.loginAs(a, "other-op", "operator", []string{"other"})
	oop.expect("DELETE", "/api/v1/topology/links/"+itoa(id), nil, 404)
	op.expect("DELETE", "/api/v1/topology/links/"+itoa(id), nil, 204)

	// suggestions: dismissed ones stay away; confirming sets the parent (the existing dependency API)
	a.expect("POST", "/api/v1/topology/suggestions/dismiss", map[string]string{"child": web1, "parent": core}, 204)
	g, _ = getTopology(t, a)
	for _, s := range g.Suggestions {
		if s.ChildID == web1 {
			t.Fatalf("dismissed suggestion shown: %+v", s)
		}
	}
	if len(g.Suggestions) != 1 || g.Suggestions[0].ChildID != topology.SystemID("other", "srv-secret") {
		t.Fatalf("suggestions after dismissing: %+v", g.Suggestions)
	}
	s := g.Suggestions[0]
	a.expect("PUT", "/api/v1/hosts/"+itoa(s.ChildHostID)+"/parent", map[string]string{"tenant": s.ParentTenant, "host": s.ParentHost}, 204)
	g, _ = getTopology(t, a)
	if len(g.Suggestions) != 0 {
		t.Fatalf("suggestion after confirming: %+v", g.Suggestions)
	}
	// parents may not close a cycle, also through dependencies found automatically
	if err := e.st.UpsertHost(ctx, store.HostRecord{Tenant: "acme", Host: "collector-hq", Site: "hq", OS: "linux", LastSeen: now}); err != nil {
		t.Fatal(err)
	}
	ids := map[string]int64{}
	var hl struct {
		Hosts []store.HostRecord `json:"hosts"`
	}
	_ = json.Unmarshal(a.expect("GET", "/api/v1/hosts", nil, 200).raw, &hl)
	for _, h := range hl.Hosts {
		ids[h.Tenant+"/"+h.Host] = h.ID
	}
	// the switch sees its site collector on a port (a neighbour report drops the shared map at once)
	rep.Results[0].Neighbors = append(rep.Results[0].Neighbors, topology.Neighbor{Protocol: "lldp", LocalPort: "ge-0/0/2", SysName: "collector-hq"})
	if st, _ := agentCall(t, e, token, "POST", "/agent/topology/report?id=collector-hq", rep); st != 204 {
		t.Fatal("report")
	}
	g, _ = getTopology(t, a)
	seen := false
	for _, ed := range g.Edges {
		if (ed.From == core && ed.To == topology.SystemID("acme", "collector-hq")) || (ed.To == core && ed.From == topology.SystemID("acme", "collector-hq")) {
			seen = strings.Join(ed.Sources, ",") == "collector,lldp"
		}
	}
	if !seen {
		t.Fatalf("collector link: %+v", g.Edges)
	}
	for _, s := range g.Suggestions {
		if s.ChildID == topology.SystemID("acme", "collector-hq") {
			t.Fatalf("collector suggested below the switch it polls: %+v", s)
		}
	}
	// sw-core is polled by collector-hq: collector-hq cannot depend on sw-core
	if r := a.call("PUT", "/api/v1/hosts/"+itoa(ids["acme/collector-hq"])+"/parent", map[string]string{"tenant": "acme", "host": "sw-core"}); r.body["field"] != "host" {
		t.Fatalf("cycle through the collector dependency: %s", r.raw)
	}
	a.expect("PUT", "/api/v1/hosts/"+itoa(ids["acme/web1"])+"/parent", map[string]string{"tenant": "acme", "host": "sw-core"}, 204)
	if r := a.call("PUT", "/api/v1/hosts/"+itoa(ids["acme/collector-hq"])+"/parent", map[string]string{"tenant": "acme", "host": "web1"}); r.body["field"] != "host" {
		t.Fatalf("cycle through two steps: %s", r.raw)
	}
	a.expect("PUT", "/api/v1/hosts/"+itoa(ids["acme/sw-core"])+"/parent", map[string]string{"tenant": "acme", "host": "collector-hq"}, 204) // the same as found automatically

	found := false
	for _, ed := range g.Edges {
		if ed.From == topology.SystemID("other", "srv-secret") && ed.To == topology.SystemID("other", "sw-other") {
			found = strings.Join(ed.Sources, ",") == "cdp,parent"
		}
	}
	if !found {
		t.Fatalf("confirmed dependency not on the map: %+v", g.Edges)
	}
}
