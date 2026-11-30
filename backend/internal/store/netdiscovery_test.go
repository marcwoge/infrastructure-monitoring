// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package store_test

import (
	"testing"

	"github.com/jackc/pgx/v5"

	"ironwatch/internal/store"
	"ironwatch/internal/testdb"
)

func TestDiscoverySchedule(t *testing.T) {
	st, dbURL := testdb.NewWithURL(t)
	ctx := t.Context()
	conn, err := pgx.Connect(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := conn.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	acme, err := st.CreateTenant(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	id, err := st.SaveDiscoverySite(ctx, store.DiscoverySite{TenantID: acme.ID, Collector: "c1", Enabled: true, Subnets: []string{"192.168.1.0/24"},
		Rate: 100, IntervalHours: 24, Secret: []byte("sealed")})
	if err != nil {
		t.Fatal(err)
	}
	// a site without ranges or switched off is never due
	if _, err := st.SaveDiscoverySite(ctx, store.DiscoverySite{TenantID: acme.ID, Collector: "c2", Enabled: true, Rate: 100, IntervalHours: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SaveDiscoverySite(ctx, store.DiscoverySite{TenantID: acme.ID, Collector: "c3", Subnets: []string{"10.0.0.0/24"}, Rate: 100, IntervalHours: 1}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"c2", "c3"} {
		if _, due, err := st.ClaimDiscoveryRun(ctx, "acme", c); due || err != nil {
			t.Fatalf("%s: %v %v", c, due, err)
		}
	}
	if _, due, _ := st.ClaimDiscoveryRun(ctx, "other", "c1"); due {
		t.Fatal("other tenant")
	}
	s, due, err := st.ClaimDiscoveryRun(ctx, "acme", "c1")
	if err != nil || !due || s.ID != id || s.Tenant != "acme" || s.RunStartedAt == nil || !s.Running || s.RunLost {
		t.Fatalf("%+v %v %v", s, due, err)
	}
	if _, due, _ := st.ClaimDiscoveryRun(ctx, "acme", "c1"); due {
		t.Fatal("due twice")
	}
	// a run without a report for hours is lost: shown so and handed out again
	exec(`UPDATE discovery_sites SET run_started_at = now() - interval '5 hours' WHERE id = $1`, id)
	if s, _ := st.DiscoverySiteByID(ctx, id); s.Running || !s.RunLost {
		t.Fatalf("lost run: %+v", s)
	}
	if _, due, _ := st.ClaimDiscoveryRun(ctx, "acme", "c1"); !due {
		t.Fatal("lost run not handed out again")
	}

	// devices are kept by MAC address (the address may change), values not read again are kept; randomised MAC
	// addresses do not identify a device, its address does
	if err := st.RecordDiscovery(ctx, id, 254, "", true, []store.DiscoveredInput{
		{IP: "192.168.1.10", MAC: "00:11:32:aa:bb:cc", Hostname: "nas01", SNMPName: "nas01", Ports: []int{443}},
		{IP: "192.168.1.11"},
		{IP: "192.168.1.30", MAC: "da:a1:19:00:00:01", RandomMAC: true},
	}); err != nil {
		t.Fatal(err)
	}
	if s, _ := st.DiscoverySiteByID(ctx, id); s.Running || s.RunLost || s.LastCompleteAt == nil {
		t.Fatalf("after the report: %+v", s)
	}
	// a run cut short: what it found is stored, the others still count as found by the last complete run
	if err := st.RecordDiscovery(ctx, id, 254, "cancelled: context deadline exceeded", false, []store.DiscoveredInput{
		{IP: "192.168.1.12", MAC: "00:11:32:aa:bb:cc"},
		{IP: "192.168.1.30", MAC: "da:a1:19:00:00:02", RandomMAC: true}, // rotated
	}); err != nil {
		t.Fatal(err)
	}
	list, err := st.ListDiscovered(ctx, store.DiscoveredQuery{Site: id})
	if err != nil || len(list) != 3 {
		t.Fatalf("%v %+v", err, list)
	}
	old, nas, phone := list[0], list[1], list[2]
	if nas.IP != "192.168.1.12" || nas.Hostname != "nas01" || nas.SNMPName != "nas01" || len(nas.Ports) != 0 || !nas.InLastRun || !old.InLastRun {
		t.Fatalf("%+v / %+v", nas, old)
	}
	if phone.Ident != "ip:192.168.1.30" || phone.MAC != "da:a1:19:00:00:02" || !phone.RandomMAC {
		t.Fatalf("random MAC: %+v", phone)
	}
	if s, _ := st.DiscoverySiteByID(ctx, id); s.LastFound != 2 || s.LastError == "" || s.LastRunAt == nil {
		t.Fatalf("%+v", s)
	}
	// tenant filter
	if l, _ := st.ListDiscovered(ctx, store.DiscoveredQuery{Tenants: []string{"other"}}); len(l) != 0 {
		t.Fatalf("tenant filter: %+v", l)
	}
	if l, _ := st.ListDiscovered(ctx, store.DiscoveredQuery{Tenants: []string{"acme"}}); len(l) != 3 {
		t.Fatalf("tenant filter: %+v", l)
	}

	// alerting: only with the alert switched on, new devices seen within two intervals
	if l, _ := st.ListDiscovered(ctx, store.DiscoveredQuery{AlertingOnly: true}); len(l) != 0 {
		t.Fatalf("alert off: %+v", l)
	}
	s, _ = st.DiscoverySiteByID(ctx, id)
	s.AlertUnknown = true
	if _, err := st.SaveDiscoverySite(ctx, s); err != nil {
		t.Fatal(err)
	}
	if l, _ := st.ListDiscovered(ctx, store.DiscoveredQuery{AlertingOnly: true}); len(l) != 3 {
		t.Fatalf("alerting: %+v", l)
	}
	// missing one daily run keeps the alert, missing two ends it
	exec(`UPDATE discovered_devices SET last_seen = now() - interval '30 hours' WHERE site = $1 AND ip = '192.168.1.11'`, id)
	exec(`UPDATE discovered_devices SET last_seen = now() - interval '50 hours' WHERE site = $1 AND ip = '192.168.1.30'`, id)
	if l, _ := st.ListDiscovered(ctx, store.DiscoveredQuery{AlertingOnly: true}); len(l) != 2 || l[0].IP != "192.168.1.11" {
		t.Fatalf("window: %+v", l)
	}
	if err := st.SetDiscoveredStatus(ctx, nas.ID, "ignored", "admin"); err != nil {
		t.Fatal(err)
	}
	if l, _ := st.ListDiscovered(ctx, store.DiscoveredQuery{AlertingOnly: true}); len(l) != 1 {
		t.Fatalf("ignored device alerts: %+v", l)
	}
	if err := st.SetDiscoveredStatus(ctx, nas.ID, "bogus", "admin"); err == nil {
		t.Fatal("invalid status stored")
	}

	// deleting the tenant deletes its sites, credentials and devices; a new tenant with the slug inherits nothing
	if err := st.DeleteTenant(ctx, acme.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateTenant(ctx, "acme", "Acme again"); err != nil {
		t.Fatal(err)
	}
	if sites, _ := st.ListDiscoverySites(ctx); len(sites) != 0 {
		t.Fatalf("sites of a deleted tenant: %+v", sites)
	}
	if l, _ := st.ListDiscovered(ctx, store.DiscoveredQuery{}); len(l) != 0 {
		t.Fatalf("devices of a deleted tenant: %+v", l)
	}
}
