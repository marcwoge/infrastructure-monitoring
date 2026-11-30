// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package topology

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"ironwatch/internal/alerting"
	"ironwatch/internal/store"
)

func testInput(now time.Time) Input {
	h := func(id int64, tenant, host, os string) store.HostRecord {
		return store.HostRecord{ID: id, Tenant: tenant, Host: host, Site: "hq", OS: os, LastSeen: now}
	}
	return Input{
		Now: now,
		Hosts: []store.HostRecord{
			h(1, "acme", "sw-core", "network"), h(2, "acme", "sw-access-02", "network"), h(3, "acme", "web1", "linux"),
			h(4, "acme", "node-a", "linux"), h(5, "acme", "vm-db", "linux"), h(6, "acme", "nas01", "linux"),
			h(7, "hoster", "hv-shared", "linux"), h(8, "acme", "vm-shop", "linux"), h(9, "hoster", "hoster-secret-sw", "network"),
			{ID: 10, Tenant: "acme", Host: "app2", Site: "hq", OS: "linux", LastSeen: now.Add(-time.Hour)},
			h(11, "acme", "collector-hq", "linux"),
		},
		Deps: map[alerting.SystemKey]alerting.Parent{
			{Tenant: "acme", Host: "vm-db"}:   {Tenant: "acme", Host: "node-a", Source: alerting.DepProxmox},
			{Tenant: "acme", Host: "vm-shop"}: {Tenant: "hoster", Host: "hv-shared", Source: alerting.DepProxmox},
			// the switch is polled by the site collector that is plugged into it
			{Tenant: "acme", Host: "sw-core"}: {Tenant: "acme", Host: "collector-hq", Source: alerting.DepCollector},
		},
		Devices: []store.Device{{TenantSlug: "acme", Name: "sw-access-02", Address: "192.0.2.12"}},
		Neighbors: []DeviceNeighbor{
			// both ends report the uplink
			{Tenant: "acme", Device: "sw-core", Neighbor: Neighbor{Protocol: ProtoLLDP, LocalPort: "xe-0/1/0", SysName: "access-switch", MgmtAddr: "192.0.2.12", PortID: "Gi1/0/48"}},
			{Tenant: "acme", Device: "sw-access-02", Neighbor: Neighbor{Protocol: ProtoLLDP, LocalPort: "Gi1/0/48", SysName: "sw-core.example.org", PortID: "ge-0/0/99"}},
			// a server by FQDN, one by the MAC address network discovery found, one not monitored
			{Tenant: "acme", Device: "sw-core", Neighbor: Neighbor{Protocol: ProtoLLDP, LocalPort: "ge-0/0/3", SysName: "web1.example.org", PortID: "02:00:5e:00:53:01", PortDesc: "eno1"}},
			{Tenant: "acme", Device: "sw-access-02", Neighbor: Neighbor{Protocol: ProtoCDP, LocalPort: "Gi1/0/5", ChassisID: "02:00:5e:00:53:66"}},
			{Tenant: "acme", Device: "sw-access-02", Neighbor: Neighbor{Protocol: ProtoLLDP, LocalPort: "Gi1/0/9", SysName: "printer-3", SysDescr: "Example printer"}},
			// the site collector on a switch port: suggesting the switch as its parent would close a cycle
			{Tenant: "acme", Device: "sw-core", Neighbor: Neighbor{Protocol: ProtoLLDP, LocalPort: "ge-0/0/2", SysName: "collector-hq"}},
			// a name that exists only in another tenant is not matched there
			{Tenant: "acme", Device: "sw-core", Neighbor: Neighbor{Protocol: ProtoLLDP, LocalPort: "ge-0/0/7", SysName: "hv-shared"}},
			// a device without metrics is left out
			{Tenant: "acme", Device: "not-polled", Neighbor: Neighbor{Protocol: ProtoLLDP, SysName: "web1"}},
		},
		Discovered: []store.DiscoveredDevice{{Tenant: "acme", MAC: "02:00:5e:00:53:66", IP: "192.0.2.30", Hostname: "nas01.example.org"}},
		Links:      []ManualLink{{ID: 3, ATenant: "acme", AHost: "nas01", BTenant: "hoster", BHost: "hoster-secret-sw", Label: "patch 12 hoster-secret-label"}},
		Positions:  []Position{{Node: SystemID("acme", "sw-core"), X: 10, Y: 20}, {Node: "sys:acme/gone", X: 1, Y: 1}},
		OpenAlerts: []store.Alert{
			{RuleKind: alerting.KindHostDown, Severity: "critical", Status: "firing", Tenant: "acme", Host: "node-a"},
			{RuleKind: "disk", Severity: "warning", Status: "firing", Tenant: "acme", Host: "web1"},
		},
	}
}

func edgeBetween(g Graph, a, b string) *Edge {
	for i, e := range g.Edges {
		if (e.From == a && e.To == b) || (e.From == b && e.To == a) {
			return &g.Edges[i]
		}
	}
	return nil
}

func nodeByID(g Graph, id string) *Node {
	for i, n := range g.Nodes {
		if n.ID == id {
			return &g.Nodes[i]
		}
	}
	return nil
}

func TestBuild(t *testing.T) {
	now := time.Now()
	g := Build(testInput(now))

	core, access := SystemID("acme", "sw-core"), SystemID("acme", "sw-access-02")
	up := edgeBetween(g, core, access)
	if up == nil || len(up.Sources) != 1 || up.Sources[0] != ProtoLLDP {
		t.Fatalf("uplink: %+v", up)
	}
	// each end's own report names its port
	ports := map[string]string{up.From: up.FromPort, up.To: up.ToPort}
	if ports[core] != "xe-0/1/0" || ports[access] != "Gi1/0/48" {
		t.Fatalf("uplink ports: %+v", up)
	}
	if e := edgeBetween(g, core, SystemID("acme", "web1")); e == nil || e.ToPort != "eno1" {
		t.Fatalf("web1 by FQDN, MAC port ID replaced by its description: %+v", e)
	}
	if e := edgeBetween(g, access, SystemID("acme", "nas01")); e == nil || e.Sources[0] != ProtoCDP {
		t.Fatalf("nas01 by chassis MAC: %+v", e)
	}
	if n := nodeByID(g, NeighborID("acme", "printer-3")); n == nil || n.Kind != KindNeighbor || n.Detail != "Example printer" || n.Site != "" && n.Site != "hq" {
		t.Fatalf("unmonitored neighbour: %+v", n)
	}
	if n := nodeByID(g, NeighborID("acme", "hv-shared")); n == nil || edgeBetween(g, core, SystemID("hoster", "hv-shared")) != nil {
		t.Fatal("neighbour matched to another tenant's system")
	}
	if nodeByID(g, NeighborID("acme", "web1")) != nil {
		t.Fatal("neighbour of a device without metrics")
	}
	// dependencies point from the guest to its node
	if e := edgeBetween(g, SystemID("acme", "vm-db"), SystemID("acme", "node-a")); e == nil || e.From != SystemID("acme", "vm-db") || e.Sources[0] != alerting.DepProxmox {
		t.Fatalf("dependency: %+v", e)
	}
	for id, want := range map[string]string{"node-a": StatusDown, "web1": StatusWarning, "app2": StatusDown, "sw-core": StatusOK} {
		if n := nodeByID(g, SystemID("acme", id)); n == nil || n.Status != want {
			t.Errorf("%s: %+v, want %s", id, n, want)
		}
	}
	if n := nodeByID(g, core); n.X == nil || *n.X != 10 || *n.Y != 20 {
		t.Fatalf("pinned position: %+v", n)
	}

	// suggestions: servers on a switch without a parent; switch to switch has no direction
	var sugg []string
	for _, s := range g.Suggestions {
		sugg = append(sugg, s.ChildID+">"+s.ParentID+"/"+s.Via)
	}
	want := []string{"sys:acme/nas01>sys:acme/sw-access-02/cdp", "sys:acme/web1>sys:acme/sw-core/lldp"}
	if strings.Join(sugg, ",") != strings.Join(want, ",") {
		t.Fatalf("suggestions %v, want %v", sugg, want)
	}
	in := testInput(now)
	in.Dismissed = map[string]bool{"sys:acme/web1|sys:acme/sw-core": true}
	in.Deps[alerting.SystemKey{Tenant: "acme", Host: "nas01"}] = alerting.Parent{Tenant: "acme", Host: "sw-core", Source: alerting.DepManual}
	if g2 := Build(in); len(g2.Suggestions) != 0 {
		t.Fatalf("dismissed or already set: %+v", g2.Suggestions)
	}
	// a build is stable: same input, same output (the map keeps its layout)
	a, _ := json.Marshal(Build(testInput(now)))
	b, _ := json.Marshal(Build(testInput(now)))
	if string(a) != string(b) {
		t.Fatal("build not deterministic")
	}
}

func TestReaches(t *testing.T) {
	k := func(h string) alerting.SystemKey { return alerting.SystemKey{Tenant: "acme", Host: h} }
	deps := map[alerting.SystemKey]alerting.Parent{
		k("vm1"):    {Tenant: "acme", Host: "Node1", Source: alerting.DepProxmox},
		k("node1"):  {Tenant: "acme", Host: "sw1", Source: alerting.DepManual},
		k("sw1"):    {Tenant: "acme", Host: "collector", Source: alerting.DepCollector},
		k("loop-a"): {Tenant: "acme", Host: "loop-b"},
		k("loop-b"): {Tenant: "acme", Host: "loop-a"},
	}
	// collector → vm1 would be a cycle (vm1 → node1 → sw1 → collector); vm1 → collector is fine
	if !alerting.Reaches(deps, k("vm1"), k("collector")) || alerting.Reaches(deps, k("collector"), k("vm1")) {
		t.Fatal("chain")
	}
	if !alerting.Reaches(deps, k("sw1"), k("SW1")) || alerting.Reaches(deps, k("loop-a"), k("vm1")) {
		t.Fatal("self or existing loop")
	}
}

func TestProjectHidesOtherTenants(t *testing.T) {
	full := Build(testInput(time.Now()))
	if nodeByID(full, SystemID("hoster", "hv-shared")) == nil {
		t.Fatal("full map lacks the hoster's systems")
	}
	g := Project(full, func(tenant string) bool { return tenant == "acme" })
	raw, _ := json.Marshal(g)
	// acme's switch names an unmonitored "hv-shared": that is acme's own neighbour, not the hoster's system
	for _, secret := range []string{"sys:hoster", `"hoster"`, "hoster-secret"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("%q leaked: %s", secret, raw)
		}
	}
	// the guest's dependency on the hoster's node and the hand-drawn link end at anonymous nodes
	var shop *Edge
	for i, e := range g.Edges {
		if e.From == SystemID("acme", "vm-shop") {
			shop = &g.Edges[i]
		}
	}
	if shop == nil || !strings.HasPrefix(shop.To, "ext:") || shop.LinkID != 0 {
		t.Fatalf("cross-tenant dependency: %+v", shop)
	}
	ext := nodeByID(g, shop.To)
	if ext == nil || ext.Kind != KindExternal || ext.Name != "" || ext.Tenant != "" || ext.HostID != 0 {
		t.Fatalf("external node: %+v", ext)
	}
	for _, e := range g.Edges {
		if e.Label != "" || e.LinkID != 0 {
			t.Fatalf("label or link of a cross-tenant link kept: %+v", e)
		}
	}
	// the hoster sees its own systems and no acme details
	h := Project(full, func(tenant string) bool { return tenant == "hoster" })
	raw, _ = json.Marshal(h)
	if strings.Contains(string(raw), "acme") || strings.Contains(string(raw), "vm-shop") || strings.Contains(string(raw), "nas01") {
		t.Fatalf("hoster sees acme: %s", raw)
	}
	if len(h.Suggestions) != 0 || len(g.Suggestions) != 2 {
		t.Fatalf("suggestions: %d / %d", len(h.Suggestions), len(g.Suggestions))
	}
}

func TestNodeTenant(t *testing.T) {
	for id, want := range map[string]string{"sys:acme/web1": "acme", "nb:acme/printer": "acme", "ext:1": "", "sys:/x": "", "sys:acme": ""} {
		got, ok := NodeTenant(id)
		if got != want && ok || ok != (want != "") {
			t.Errorf("%s: %q %v", id, got, ok)
		}
	}
}
