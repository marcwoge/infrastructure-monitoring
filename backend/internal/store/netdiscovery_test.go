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
	id, err := st.SaveDiscoverySite(ctx, store.DiscoverySite{Tenant: "acme", Collector: "c1", Enabled: true, Subnets: []string{"192.168.1.0/24"},
		Rate: 100, IntervalHours: 24})
	if err != nil {
		t.Fatal(err)
	}
	// a site without ranges or switched off is never due
	empty, _ := st.SaveDiscoverySite(ctx, store.DiscoverySite{Tenant: "acme", Collector: "c2", Enabled: true, Rate: 100, IntervalHours: 1})
	off, _ := st.SaveDiscoverySite(ctx, store.DiscoverySite{Tenant: "acme", Collector: "c3", Subnets: []string{"10.0.0.0/24"}, Rate: 100, IntervalHours: 1})
	for _, c := range []string{"c2", "c3"} {
		if _, due, err := st.ClaimDiscoveryRun(ctx, "acme", c); due || err != nil {
			t.Fatalf("%s: %v %v", c, due, err)
		}
	}
	_, _ = empty, off
	if _, due, _ := st.ClaimDiscoveryRun(ctx, "other", "c1"); due {
		t.Fatal("other tenant")
	}
	s, due, err := st.ClaimDiscoveryRun(ctx, "acme", "c1")
	if err != nil || !due || s.ID != id || s.RunStartedAt == nil {
		t.Fatalf("%+v %v %v", s, due, err)
	}
	if _, due, _ := st.ClaimDiscoveryRun(ctx, "acme", "c1"); due {
		t.Fatal("due twice")
	}
	// the interval since the last start has passed
	conn, err := pgx.Connect(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, `UPDATE discovery_sites SET run_started_at = now() - interval '25 hours' WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	if _, due, _ := st.ClaimDiscoveryRun(ctx, "acme", "c1"); !due {
		t.Fatal("not due after the interval")
	}

	// devices are kept by MAC address (the address may change), values not read again are kept
	if err := st.RecordDiscovery(ctx, id, 254, "", []store.DiscoveredInput{
		{IP: "192.168.1.10", MAC: "00:11:32:aa:bb:cc", Hostname: "nas01", SNMPName: "nas01", Ports: []int{443}},
		{IP: "192.168.1.11"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordDiscovery(ctx, id, 254, "partial", []store.DiscoveredInput{{IP: "192.168.1.12", MAC: "00:11:32:aa:bb:cc"}}); err != nil {
		t.Fatal(err)
	}
	list, err := st.ListDiscovered(ctx, store.DiscoveredQuery{Site: id})
	if err != nil || len(list) != 2 {
		t.Fatalf("%v %+v", err, list)
	}
	nas, old := list[1], list[0]
	if nas.IP != "192.168.1.12" || nas.Hostname != "nas01" || nas.SNMPName != "nas01" || len(nas.Ports) != 0 || !nas.InLastRun || old.InLastRun {
		t.Fatalf("%+v / %+v", nas, old)
	}
	if s, _ := st.DiscoverySiteByID(ctx, id); s.LastFound != 1 || s.LastError != "partial" || s.LastRunAt == nil {
		t.Fatalf("%+v", s)
	}
	// tenant filter
	if l, _ := st.ListDiscovered(ctx, store.DiscoveredQuery{Tenants: []string{"other"}}); len(l) != 0 {
		t.Fatalf("tenant filter: %+v", l)
	}
	if l, _ := st.ListDiscovered(ctx, store.DiscoveredQuery{Tenants: []string{"acme"}}); len(l) != 2 {
		t.Fatalf("tenant filter: %+v", l)
	}
	// alerting: only with the alert switched on, new devices of the last run
	if l, _ := st.ListDiscovered(ctx, store.DiscoveredQuery{AlertingOnly: true}); len(l) != 0 {
		t.Fatalf("alert off: %+v", l)
	}
	s, _ = st.DiscoverySiteByID(ctx, id)
	s.AlertUnknown = true
	if _, err := st.SaveDiscoverySite(ctx, s); err != nil {
		t.Fatal(err)
	}
	if l, _ := st.ListDiscovered(ctx, store.DiscoveredQuery{AlertingOnly: true}); len(l) != 1 || l[0].IP != "192.168.1.12" {
		t.Fatalf("alerting: %+v", l)
	}
	if err := st.SetDiscoveredStatus(ctx, nas.ID, "ignored", "admin"); err != nil {
		t.Fatal(err)
	}
	if l, _ := st.ListDiscovered(ctx, store.DiscoveredQuery{AlertingOnly: true}); len(l) != 0 {
		t.Fatalf("ignored device alerts: %+v", l)
	}
	if err := st.SetDiscoveredStatus(ctx, nas.ID, "bogus", "admin"); err == nil {
		t.Fatal("invalid status stored")
	}
}
