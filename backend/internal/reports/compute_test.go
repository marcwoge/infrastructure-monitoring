// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package reports

import (
	"math"
	"testing"
	"time"

	"ironwatch/internal/store"
)

var berlin, _ = time.LoadLocation("Europe/Berlin")

// October 2026 in Berlin: 31 days, with the switch from summer to winter time (744 + 1 hours).
var (
	octFrom = time.Date(2026, 10, 1, 0, 0, 0, 0, berlin)
	octTo   = time.Date(2026, 11, 1, 0, 0, 0, 0, berlin)
	octLen  = octTo.Sub(octFrom)
	after   = octTo.Add(10 * 24 * time.Hour)
)

func ptr[T any](v T) *T { return &v }

func at(day, hour, minute int) time.Time { return time.Date(2026, 10, day, hour, minute, 0, 0, berlin) }

func outage(kind, host, subject string, start time.Time, end *time.Time) store.Alert {
	return store.Alert{RuleKind: kind, Tenant: "acme", Host: host, Subject: subject, Severity: "critical",
		StartedAt: start, FiringAt: ptr(start), ResolvedAt: end}
}

func baseInput() Input {
	long := octFrom.AddDate(-1, 0, 0)
	return Input{
		Tenant: "acme", Name: "Acme", SLATarget: 99.9, From: octFrom, To: octTo, Now: after, Location: berlin,
		Hosts: []store.HostRecord{
			{ID: 1, Tenant: "acme", Host: "srv-a", Site: "hq", FirstSeen: long},
			{ID: 2, Tenant: "acme", Host: "switch-1", Site: "hq", OS: "network", FirstSeen: long}, // a device, not a system
			{ID: 3, Tenant: "other", Host: "srv-x", FirstSeen: long},
		},
		Devices: []store.Device{
			{TenantSlug: "acme", Name: "switch-1", Site: "hq", Enabled: true, CreatedAt: long},
			{TenantSlug: "acme", Name: "old-router", Enabled: false, CreatedAt: long},
		},
		Checks: []store.Check{{TenantSlug: "acme", Name: "Website", Type: "http", Target: "https://acme.example", Enabled: true, CreatedAt: long}},
	}
}

func near(t *testing.T, what string, got *float64, want float64) {
	t.Helper()
	if got == nil || math.Abs(*got-want) > 1e-9 {
		t.Fatalf("%s: got %v, want %v", what, deref(got), want)
	}
}

func deref(p *float64) any {
	if p == nil {
		return nil
	}
	return *p
}

func find(t *testing.T, list []Object, name string) Object {
	t.Helper()
	for _, o := range list {
		if o.Name == name {
			return o
		}
	}
	t.Fatalf("%s not in %v", name, list)
	return Object{}
}

func TestComputeNoOutages(t *testing.T) {
	r := Compute(baseInput())
	if len(r.Systems) != 1 || len(r.Devices) != 1 || len(r.Checks) != 1 {
		t.Fatalf("objects: %d systems, %d devices, %d checks", len(r.Systems), len(r.Devices), len(r.Checks))
	}
	for _, o := range append(append(r.Systems, r.Devices...), r.Checks...) {
		near(t, o.Name, o.Availability, 100)
		if o.MeasuredSec != int64(octLen.Seconds()) || o.SLAMet == nil || !*o.SLAMet {
			t.Fatalf("%s: %+v", o.Name, o)
		}
	}
	near(t, "tenant", r.Availability, 100)
	if r.SLAMet == nil || !*r.SLAMet || len(r.Incidents) != 0 || len(r.Days) != 31 || r.Days[0].Date != "2026-10-01" || r.Days[30].Date != "2026-10-31" {
		t.Fatalf("report: %+v", r)
	}
}

func TestComputeOutagesAcrossPeriodBoundaries(t *testing.T) {
	in := baseInput()
	in.Alerts = []store.Alert{
		// began in September, ended 2 hours into October: only those 2 hours count
		outage("device_down", "switch-1", "", time.Date(2026, 9, 30, 20, 0, 0, 0, berlin), ptr(at(1, 2, 0))),
		// began on the last evening of October and lasts into November: 1 hour counts
		outage("check_failed", "", "Website", at(31, 23, 0), ptr(time.Date(2026, 11, 1, 5, 0, 0, 0, berlin))),
		// another tenant's outage of a system with the same name must not count
		{RuleKind: "host_down", Tenant: "other", Host: "srv-a", StartedAt: at(5, 0, 0), FiringAt: ptr(at(5, 0, 0)), ResolvedAt: ptr(at(6, 0, 0))},
		// pending only (never fired): no outage
		{RuleKind: "host_down", Tenant: "acme", Host: "srv-a", StartedAt: at(7, 0, 0), ResolvedAt: ptr(at(7, 1, 0))},
		// a device without data (its collector stopped) is not an outage of the device
		outage("host_down", "switch-1", "", at(8, 0, 0), ptr(at(8, 3, 0))),
	}
	r := Compute(in)
	dev := find(t, r.Devices, "switch-1")
	if dev.DowntimeSec != 7200 || dev.Incidents != 1 {
		t.Fatalf("device: %+v", dev)
	}
	near(t, "device", dev.Availability, 100*(1-7200/octLen.Seconds()))
	chk := find(t, r.Checks, "Website")
	if chk.DowntimeSec != 3600 {
		t.Fatalf("check: %+v", chk)
	}
	near(t, "system", find(t, r.Systems, "srv-a").Availability, 100)
	if len(r.Incidents) != 2 {
		t.Fatalf("incidents: %+v", r.Incidents)
	}
	// the whole outage is reported, the counted part only within the period
	if i := r.Incidents[0]; i.Object != "switch-1" || i.DurationSec != 6*3600 || i.DowntimeSec != 7200 {
		t.Fatalf("first incident: %+v", i)
	}
	if i := r.Incidents[1]; i.Object != "Website" || i.DurationSec != 6*3600 || i.DowntimeSec != 3600 {
		t.Fatalf("second incident: %+v", i)
	}
	if r.Summary.DowntimeSec != 3*3600 || r.Summary.Incidents != 2 {
		t.Fatalf("summary: %+v", r.Summary)
	}
	// tenant: time-weighted over the three objects
	near(t, "tenant", r.Availability, 100*(1-3*3600/(3*octLen.Seconds())))
	if r.Days[0].DowntimeSec != 7200 || r.Days[30].DowntimeSec != 3600 || r.Days[1].DowntimeSec != 0 {
		t.Fatalf("days: %+v %+v", r.Days[0], r.Days[30])
	}
}

func TestComputeMaintenanceIsExcluded(t *testing.T) {
	in := baseInput()
	in.Alerts = []store.Alert{
		// 4 hours down, of which 3 hours in maintenance of the site
		outage("host_down", "srv-a", "", at(10, 1, 0), ptr(at(10, 5, 0))),
	}
	in.Alerts[0].Threshold = ptr(5.0) // host_down fires after 5 minutes of silence: the outage began 5 minutes earlier
	in.Windows = []store.MaintenanceWindow{
		{Tenant: "acme", Site: "hq", StartsAt: at(10, 0, 0), EndsAt: at(10, 4, 0), Reason: "Patch day"},
		{Tenant: "other", StartsAt: at(1, 0, 0), EndsAt: at(31, 0, 0), Reason: "foreign"}, // another tenant
		{Tenant: "acme", Host: "srv-b", StartsAt: at(12, 0, 0), EndsAt: at(12, 1, 0), Reason: "other system"},
	}
	r := Compute(in)
	sys := find(t, r.Systems, "srv-a")
	if sys.MaintenanceSec != 4*3600 || sys.MaintenanceDownSec != 3*3600+5*60 || sys.DowntimeSec != 3600 {
		t.Fatalf("system: %+v", sys)
	}
	near(t, "system", sys.Availability, 100*(1-3600/(octLen.Seconds()-4*3600)))
	// the check has no site: the site's maintenance does not apply to it
	if c := find(t, r.Checks, "Website"); c.MaintenanceSec != 0 {
		t.Fatalf("check: %+v", c)
	}
	if d := find(t, r.Devices, "switch-1"); d.MaintenanceSec != 4*3600 {
		t.Fatalf("device in the same site: %+v", d)
	}
	if len(r.Incidents) != 1 || !r.Incidents[0].Maintenance || r.Incidents[0].DowntimeSec != 3600 || !r.Incidents[0].Start.Equal(at(10, 0, 55)) {
		t.Fatalf("incident: %+v", r.Incidents)
	}
	// the tenant's windows are listed, those of other tenants not
	if len(r.Maintenance) != 2 || r.Maintenance[0].Scope != "hq" || r.Maintenance[0].DurationSec != 4*3600 || r.Maintenance[1].Scope != "srv-b" {
		t.Fatalf("maintenance: %+v", r.Maintenance)
	}
}

func TestComputeGlobalMaintenanceAndOverlappingAlerts(t *testing.T) {
	in := baseInput()
	in.Alerts = []store.Alert{
		outage("check_failed", "", "Website", at(3, 10, 0), ptr(at(3, 12, 0))),
		outage("check_failed", "", "Website", at(3, 11, 0), ptr(at(3, 13, 0))), // overlaps: counted once
	}
	in.Windows = []store.MaintenanceWindow{{Tenant: "", StartsAt: at(3, 12, 30), EndsAt: at(3, 14, 0)}} // everything
	r := Compute(in)
	c := find(t, r.Checks, "Website")
	if c.DowntimeSec != 2*3600+30*60 || c.MaintenanceDownSec != 30*60 || c.MaintenanceSec != 90*60 || c.Incidents != 2 {
		t.Fatalf("check: %+v", c)
	}
}

func TestComputeOngoingAndCurrentPeriod(t *testing.T) {
	in := baseInput()
	in.Now = at(15, 12, 0) // report for the running month
	in.Alerts = []store.Alert{outage("host_down", "srv-a", "", at(15, 6, 0), nil)}
	r := Compute(in)
	sys := find(t, r.Systems, "srv-a")
	measured := at(15, 12, 0).Sub(octFrom)
	if sys.MeasuredSec != int64(measured.Seconds()) || sys.DowntimeSec != 6*3600 {
		t.Fatalf("system: %+v", sys)
	}
	if r.Incidents[0].End != nil || r.Incidents[0].DurationSec != 6*3600 {
		t.Fatalf("ongoing incident: %+v", r.Incidents[0])
	}
	// future days have no availability
	if r.Days[20].Availability != nil || r.Days[14].Availability == nil {
		t.Fatalf("days: %+v %+v", r.Days[14], r.Days[20])
	}
}

func TestComputeNoData(t *testing.T) {
	in := baseInput()
	// a system that appeared after the period, a check created in the middle of it
	in.Hosts = append(in.Hosts, store.HostRecord{Tenant: "acme", Host: "new", FirstSeen: after})
	in.Checks[0].CreatedAt = at(16, 0, 0)
	in.Alerts = []store.Alert{outage("check_failed", "", "Website", at(20, 0, 0), ptr(at(20, 1, 0)))}
	r := Compute(in)
	if o := find(t, r.Systems, "new"); o.Availability != nil || o.SLAMet != nil || o.MeasuredSec != 0 {
		t.Fatalf("new system: %+v", o)
	}
	c := find(t, r.Checks, "Website")
	near(t, "check", c.Availability, 100*(1-3600/octTo.Sub(at(16, 0, 0)).Seconds()))
	if r.Summary.Objects != 3 {
		t.Fatalf("objects with data: %d", r.Summary.Objects)
	}

	// a tenant without any objects
	empty := Compute(Input{Tenant: "void", Name: "Void", SLATarget: 99.9, From: octFrom, To: octTo, Now: after, Location: berlin})
	if empty.Availability != nil || empty.SLAMet != nil || len(empty.Days) != 31 || empty.Days[0].Availability != nil {
		t.Fatalf("empty: %+v", empty)
	}

	// an object that was in maintenance the whole time has no availability either
	in = baseInput()
	in.Windows = []store.MaintenanceWindow{{Tenant: "acme", Host: "srv-a", StartsAt: octFrom.Add(-time.Hour), EndsAt: octTo.Add(time.Hour)}}
	if o := find(t, Compute(in).Systems, "srv-a"); o.Availability != nil || o.MaintenanceSec != int64(octLen.Seconds()) {
		t.Fatalf("maintenance only: %+v", o)
	}
}

func TestComputeSLAMissed(t *testing.T) {
	in := baseInput()
	in.SLATarget = 99.95
	// 1 hour of 745: 99.866 %
	in.Alerts = []store.Alert{outage("host_down", "srv-a", "", at(2, 0, 0), ptr(at(2, 1, 0)))}
	r := Compute(in)
	sys := find(t, r.Systems, "srv-a")
	if sys.SLAMet == nil || *sys.SLAMet || r.Summary.Missed != 1 {
		t.Fatalf("system: %+v summary %+v", sys, r.Summary)
	}
	// the tenant as a whole (3 objects) still meets the target
	if r.SLAMet == nil || !*r.SLAMet {
		t.Fatalf("tenant: %v", deref(r.Availability))
	}
	// incidents of objects that are no longer monitored are listed without counting for any object
	in.Alerts = append(in.Alerts, outage("device_down", "old-router", "", at(3, 0, 0), ptr(at(3, 2, 0))))
	r = Compute(in)
	if len(r.Incidents) != 2 || r.Incidents[1].DowntimeSec != 7200 || r.Summary.DowntimeSec != 3600 {
		t.Fatalf("removed object: %+v %+v", r.Incidents, r.Summary)
	}
}

func TestPeriods(t *testing.T) {
	now := time.Date(2026, 11, 25, 10, 0, 0, 0, berlin)
	from, to, err := ParsePeriod("", "", "", now, berlin)
	if err != nil || !from.Equal(octFrom) || !to.Equal(octTo) {
		t.Fatalf("last month: %v %v %v", from, to, err)
	}
	from, to, _ = ParsePeriod(PeriodThisMonth, "", "", now, berlin)
	if !from.Equal(octTo) || !to.Equal(time.Date(2026, 12, 1, 0, 0, 0, 0, berlin)) {
		t.Fatalf("this month: %v %v", from, to)
	}
	from, to, err = ParsePeriod(PeriodCustom, "2026-10-05", "2026-10-05", now, berlin)
	if err != nil || !from.Equal(at(5, 0, 0)) || !to.Equal(at(6, 0, 0)) {
		t.Fatalf("one day: %v %v %v", from, to, err)
	}
	// January: the previous month is December of the year before
	from, _ = PreviousMonth(time.Date(2027, 1, 1, 0, 30, 0, 0, berlin), berlin)
	if !from.Equal(time.Date(2026, 12, 1, 0, 0, 0, 0, berlin)) {
		t.Fatalf("previous of January: %v", from)
	}
	for _, c := range []struct{ preset, from, to, field string }{
		{"weekly", "", "", "period"},
		{PeriodCustom, "x", "2026-10-01", "from"},
		{PeriodCustom, "2026-10-01", "", "to"},
		{PeriodCustom, "2026-10-05", "2026-10-04", "to"},
		{PeriodCustom, "2025-01-01", "2026-10-01", "to"},
		{PeriodCustom, "2026-12-01", "2026-12-02", "from"},
	} {
		_, _, err := ParsePeriod(c.preset, c.from, c.to, now, berlin)
		if p, ok := IsPeriodError(err); !ok || p.Field != c.field {
			t.Fatalf("%v: %v", c, err)
		}
	}
}

func TestFormatting(t *testing.T) {
	if s := FormatPercent("de", ptr(99.99996)); s != "99,999 %" {
		t.Fatalf("percent de: %q", s)
	}
	if s := FormatPercent("en", ptr(100.0)); s != "100.000 %" {
		t.Fatalf("percent en: %q", s)
	}
	for sec, want := range map[int64]string{0: "0 min", 30: "< 1 min", 600: "10 min", 3*3600 + 120: "3 h 2 min", 2*86400 + 3600 + 60: "2 d 1 h"} {
		if s := FormatDuration("en", sec); s != want {
			t.Fatalf("%d: %q, want %q", sec, s, want)
		}
	}
	if s := FormatPeriod("de", octFrom, octTo, berlin); s != "01.10.2026 – 31.10.2026" {
		t.Fatalf("period: %q", s)
	}
	if s := MonthName("de", octFrom); s != "Oktober 2026" {
		t.Fatalf("month: %q", s)
	}
}

func TestRedact(t *testing.T) {
	in := baseInput()
	in.Windows = []store.MaintenanceWindow{{Tenant: "acme", StartsAt: at(10, 0, 0), EndsAt: at(10, 4, 0), Reason: "internal note"}}
	list := []Report{Compute(in)}
	Redact(list)
	r := list[0]
	for _, objs := range [][]Object{r.Systems, r.Devices, r.Checks} {
		for _, o := range objs {
			if o.Detail != "" || o.HostID != 0 {
				t.Fatalf("not redacted: %+v", o)
			}
		}
	}
	if len(r.Systems)+len(r.Devices)+len(r.Checks) == 0 || len(r.Maintenance) != 1 || r.Maintenance[0].Reason != "" {
		t.Fatalf("report %+v", r)
	}
}
