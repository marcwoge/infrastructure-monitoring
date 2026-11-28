// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package alerting

import (
	"context"
	"strings"
	"testing"
	"time"

	"ironwatch/internal/store"
	"ironwatch/internal/upstream"
)

type fakeDepStore struct {
	devices   []store.Device
	instances []store.ExtensionInstance
}

func (f fakeDepStore) ListDevices(context.Context) ([]store.Device, error) { return f.devices, nil }
func (f fakeDepStore) ListExtensionInstances(context.Context) ([]store.ExtensionInstance, error) {
	return f.instances, nil
}

func TestDependencies(t *testing.T) {
	hosts := []store.HostRecord{
		{Tenant: "acme", Host: "pve01"}, {Tenant: "acme", Host: "pve"}, // node agent and Proxmox package instance
		{Tenant: "acme", Host: "cache-01"}, {Tenant: "acme", Host: "Inventory.corp.example"}, {Tenant: "acme", Host: "app-01"},
		{Tenant: "acme", Host: "web01"}, {Tenant: "beta", Host: "web01"}, // the same name in two tenants
		{Tenant: "acme", Host: "esx-vm"}, {Tenant: "acme", Host: "vcenter"},
		{Tenant: "acme", Host: "coll-a"}, {Tenant: "acme", Host: "sw-core"}, {Tenant: "acme", Host: "ups-1"},
		{Tenant: "acme", Host: "app", ParentTenant: "acme", ParentHost: "web01"},
		{Tenant: "acme", Host: "app-01-db", ParentTenant: "acme", ParentHost: "app-01"},
	}
	query := func(_ context.Context, q string) ([]upstream.Sample, error) {
		pve := func(name, node string) upstream.Sample {
			return upstream.Sample{Labels: map[string]string{"tenant": "acme", "host": "pve", "name": name, "node": node}, Value: 1}
		}
		switch q {
		case depProxmoxQuery:
			return []upstream.Sample{
				pve("cache-01", "pve01"), pve("inventory", "pve01"), // short name of an FQDN host
				pve("app-01", "pve02"),        // node without agent: the Proxmox system
				pve("web01", "pve01"),         // two tenants have web01: the instance's tenant wins
				pve("unknown-guest", "pve01"), // no agent: ignored
				pve("app", "pve01"),           // set by an administrator: stays
			}, nil
		case depVSphereQuery:
			return []upstream.Sample{{Labels: map[string]string{"tenant": "acme", "host": "vcenter", "name": "esx-vm", "esx": "esx01.corp"}, Value: 1}}, nil
		}
		return nil, nil
	}
	st := fakeDepStore{
		devices:   []store.Device{{TenantSlug: "acme", Name: "sw-core", Collector: "coll-a", Enabled: true}, {TenantSlug: "acme", Name: "central-sw", Enabled: true}},
		instances: []store.ExtensionInstance{{TenantSlug: "acme", Name: "ups-1", Collector: "coll-a", Enabled: true}},
	}
	deps, err := Dependencies(context.Background(), st, query, hosts)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"cache-01":               "acme/pve01 proxmox",
		"inventory.corp.example": "acme/pve01 proxmox",
		"app-01":                 "acme/pve proxmox",
		"web01":                  "acme/pve01 proxmox",
		"esx-vm":                 "acme/vcenter vsphere",
		"sw-core":                "acme/coll-a collector",
		"ups-1":                  "acme/coll-a collector",
		"app":                    "acme/web01 manual",
		"app-01-db":              "acme/app-01 manual",
	}
	for host, w := range want {
		p, ok := deps[keyOf("acme", host)]
		if got := p.Cause() + " " + p.Source; !ok || got != w {
			t.Errorf("%s: %q (%v), want %q", host, got, ok, w)
		}
	}
	if len(deps) != len(want) {
		t.Errorf("unexpected dependencies: %+v", deps)
	}

	// pve01 down: its guests and, transitively, what depends on them have it as root cause
	down := map[SystemKey]bool{keyOf("acme", "pve01"): true, keyOf("acme", "web01"): true}
	for host, cause := range map[string]string{"cache-01": "acme/pve01", "app": "acme/pve01", "web01": "acme/pve01"} {
		if p, ok := CauseOf(keyOf("acme", host), deps, down); !ok || p.Cause() != cause {
			t.Errorf("%s: cause %q %v", host, p.Cause(), ok)
		}
	}
	if _, ok := CauseOf(keyOf("acme", "app-01-db"), deps, down); ok {
		t.Error("app-01 and pve are up: no cause")
	}
	// a cycle set by an administrator ends
	cyc := map[SystemKey]Parent{keyOf("a", "x"): {Tenant: "a", Host: "y"}, keyOf("a", "y"): {Tenant: "a", Host: "x"}}
	if p, ok := CauseOf(keyOf("a", "x"), cyc, map[SystemKey]bool{keyOf("a", "y"): true}); !ok || p.Host != "y" {
		t.Errorf("cycle: %+v %v", p, ok)
	}
}

// A failed Proxmox node is reported; its containers are follow-on faults – reported only if they stay down after
// the node is back.
func TestFollowOnFaults(t *testing.T) {
	f := newFixture(t)
	stale := f.now.Add(-10 * time.Minute)
	f.src.hosts = []upstream.Host{
		{Tenant: "acme", Host: "pve01", LastSeen: stale},
		{Tenant: "acme", Host: "srv-cache", LastSeen: stale},
		{Tenant: "acme", Host: "srv-inventory", LastSeen: stale},
		{Tenant: "acme", Host: "pve", LastSeen: f.now},
	}
	guest := func(name string) upstream.Sample {
		return upstream.Sample{Labels: map[string]string{"tenant": "acme", "host": "pve", "name": name, "node": "pve01"}, Value: 1}
	}
	f.src.results = map[string][]upstream.Sample{depProxmoxQuery: {guest("srv-cache"), guest("srv-inventory")}}
	f.eval()

	msgs := f.all.take()
	if len(msgs) != 1 || !strings.Contains(msgs[0].Title, "pve01 ist nicht erreichbar") {
		t.Fatalf("only the node is reported: %+v", msgs)
	}
	causes := map[string]string{}
	for _, a := range f.open() {
		c := ""
		if a.CausedBy != nil {
			c = *a.CausedBy
		}
		causes[a.Host] = c
	}
	if len(causes) != 3 || causes["pve01"] != "" || causes["srv-cache"] != "acme/pve01" || causes["srv-inventory"] != "acme/pve01" {
		t.Fatalf("causes: %v", causes)
	}
	// reminders for critical alerts: the node again, its containers still not
	f.now = f.now.Add(241 * time.Minute)
	f.src.mu.Lock()
	f.src.hosts[3].LastSeen = f.now // the Proxmox API (another node) keeps answering
	f.src.mu.Unlock()
	f.eval()
	if m := f.all.take(); len(m) != 1 || !strings.Contains(m[0].Title, "pve01") {
		t.Fatalf("repeat only for the cause: %+v", m)
	}

	// all three alerts are one incident
	ids := map[int64]bool{}
	for _, a := range f.open() {
		if a.IncidentID == nil {
			t.Fatalf("no incident: %+v", a)
		}
		ids[*a.IncidentID] = true
	}
	if len(ids) != 1 {
		t.Fatalf("expected one incident, got %v", ids)
	}

	// the node is back, inventory as well; srv-cache stays down: now it is a fault of its own, still part of the
	// incident – reported as an update once the incident window has passed since the last message, no all-clear yet
	f.src.mu.Lock()
	f.src.hosts[0].LastSeen, f.src.hosts[2].LastSeen, f.src.hosts[3].LastSeen = f.now, f.now, f.now
	f.src.mu.Unlock()
	f.now = f.now.Add(time.Minute)
	f.eval()
	if m := f.all.take(); len(m) != 0 {
		t.Fatalf("held for the bundled update: %+v", m)
	}
	f.now = f.now.Add(4 * time.Minute)
	f.src.mu.Lock()
	f.src.hosts[0].LastSeen, f.src.hosts[2].LastSeen, f.src.hosts[3].LastSeen = f.now, f.now, f.now
	f.src.mu.Unlock()
	f.eval()
	msgs = f.all.take()
	if len(msgs) != 1 || msgs[0].Title != "[KRITISCH] Vorfall pve01: 1 weiterer Alarm" ||
		!strings.Contains(msgs[0].Body, "- [KRITISCH] srv-cache ist nicht erreichbar") || strings.Contains(msgs[0].Body, "srv-inventory") {
		t.Fatalf("update after recovery: %+v", msgs)
	}

	// srv-cache is back as well: one all-clear for the incident
	f.src.mu.Lock()
	f.src.hosts[1].LastSeen = f.now
	f.src.mu.Unlock()
	f.now = f.now.Add(time.Minute)
	f.eval()
	msgs = f.all.take()
	if len(msgs) != 1 || msgs[0].Title != "[BEHOBEN] Vorfall pve01: alle 3 Alarme behoben" {
		t.Fatalf("all-clear: %+v", msgs)
	}
}
