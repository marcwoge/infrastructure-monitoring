// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

// Package reports computes availability reports (SLA) per tenant from the alert history, renders them as PDF and
// sends them monthly by e-mail.
//
// Availability is derived from the outage alerts stored in PostgreSQL (host_down, device_down, check_failed): the
// alert history is kept without a retention limit, records the start and end of every outage and already applies
// the "for" delays of the rules, whereas the metrics in VictoriaMetrics expire (90 days by default) and contain no
// samples at all while a system is down. Maintenance windows (also kept as history) are taken out of the measured
// time: downtime within a window does not count against the availability and is shown separately.
package reports

import (
	"sort"
	"strings"
	"time"

	"ironwatch/internal/store"
)

// Object kinds.
const (
	KindSystem = "system"
	KindDevice = "device"
	KindCheck  = "check"
)

// Alert rules that stand for an outage of an object (see alerting.Kind*).
const (
	ruleHostDown    = "host_down"
	ruleDeviceDown  = "device_down"
	ruleCheckFailed = "check_failed"
)

// OutageRules are the alert rules evaluated for reports.
var OutageRules = []string{ruleHostDown, ruleDeviceDown, ruleCheckFailed}

// Input is everything needed to compute the report of one tenant.
type Input struct {
	Tenant, Name string
	SLATarget    float64
	From, To     time.Time // reported period [From, To)
	Now          time.Time // the part of the period after Now is not measured
	Location     *time.Location
	Hosts        []store.HostRecord // registry; devices (os "network") are taken from Devices
	Devices      []store.Device
	Checks       []store.Check
	Alerts       []store.Alert             // outage alerts (OutageRules) of the tenant
	Windows      []store.MaintenanceWindow // maintenance windows overlapping the period (all tenants)
	// ObjectDays also computes the availability per day of every object (Object.Days).
	ObjectDays bool
}

// Object is the availability of one system, device or check.
type Object struct {
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	Site   string `json:"site,omitempty"`
	Detail string `json:"detail,omitempty"` // check type and target, operating system or device address
	HostID int64  `json:"hostId,omitempty"`
	// MeasuredSec is the time the object was monitored in the period, including maintenance.
	MeasuredSec    int64 `json:"measuredSec"`
	MaintenanceSec int64 `json:"maintenanceSec"`
	// DowntimeSec counts outages outside maintenance; outages during maintenance are in MaintenanceDownSec.
	DowntimeSec        int64 `json:"downtimeSec"`
	MaintenanceDownSec int64 `json:"maintenanceDownSec"`
	Incidents          int   `json:"incidents"`
	// Availability in percent; nil when nothing was measured (object added after the period, or only maintenance).
	Availability *float64 `json:"availability"`
	SLAMet       *bool    `json:"slaMet"`
	// Days is the availability per day (only with Input.ObjectDays, for status pages).
	Days []Day `json:"days,omitempty"`
}

// Incident is one outage overlapping the period.
type Incident struct {
	Kind     string     `json:"kind"`
	Object   string     `json:"object"`
	Severity string     `json:"severity"`
	Start    time.Time  `json:"start"`
	End      *time.Time `json:"end"` // nil = still ongoing
	// DurationSec is the whole outage (until now if ongoing), also outside the period.
	DurationSec int64 `json:"durationSec"`
	// DowntimeSec is the part within the period and outside maintenance (what counts against the SLA).
	DowntimeSec int64 `json:"downtimeSec"`
	// Maintenance: the outage overlaps a maintenance window.
	Maintenance bool `json:"maintenance"`
}

// Maintenance is a maintenance window of the tenant within the period.
type Maintenance struct {
	Scope       string    `json:"scope"` // "" = whole tenant (or everything), else site or system name
	Reason      string    `json:"reason"`
	Start       time.Time `json:"start"`
	End         time.Time `json:"end"`
	DurationSec int64     `json:"durationSec"` // within the period
}

// Day is the availability of all objects of the tenant on one day.
type Day struct {
	Date         string   `json:"date"` // YYYY-MM-DD in the report's time zone
	Availability *float64 `json:"availability"`
	DowntimeSec  int64    `json:"downtimeSec"`
}

// Report is the availability report of one tenant.
type Report struct {
	Tenant       string        `json:"tenant"`
	Name         string        `json:"name"`
	From         time.Time     `json:"from"`
	To           time.Time     `json:"to"`
	SLATarget    float64       `json:"slaTarget"`
	Availability *float64      `json:"availability"` // time-weighted over all objects
	SLAMet       *bool         `json:"slaMet"`
	Summary      Summary       `json:"summary"`
	Systems      []Object      `json:"systems"`
	Devices      []Object      `json:"devices"`
	Checks       []Object      `json:"checks"`
	Incidents    []Incident    `json:"incidents"`
	Maintenance  []Maintenance `json:"maintenance"`
	Days         []Day         `json:"days"`
}

// Summary sums up the objects of a report.
type Summary struct {
	Objects        int   `json:"objects"`
	Missed         int   `json:"missed"` // objects below the SLA target
	Incidents      int   `json:"incidents"`
	DowntimeSec    int64 `json:"downtimeSec"`
	MaintenanceSec int64 `json:"maintenanceSec"`
}

// ---------- intervals ----------

type span struct{ a, b time.Time }

func (s span) dur() time.Duration { return s.b.Sub(s.a) }

// merge sorts spans and joins overlapping ones; empty spans are dropped.
func merge(in []span) []span {
	var list []span
	for _, s := range in {
		if s.b.After(s.a) {
			list = append(list, s)
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].a.Before(list[j].a) })
	var out []span
	for _, s := range list {
		if n := len(out); n > 0 && !s.a.After(out[n-1].b) {
			if s.b.After(out[n-1].b) {
				out[n-1].b = s.b
			}
			continue
		}
		out = append(out, s)
	}
	return out
}

// clip limits merged spans to [a, b).
func clip(in []span, a, b time.Time) []span {
	var out []span
	for _, s := range in {
		if s.a.Before(a) {
			s.a = a
		}
		if s.b.After(b) {
			s.b = b
		}
		if s.b.After(s.a) {
			out = append(out, s)
		}
	}
	return out
}

func total(in []span) time.Duration {
	var d time.Duration
	for _, s := range in {
		d += s.dur()
	}
	return d
}

// intersect returns the overlap of two merged span lists.
func intersect(x, y []span) []span {
	var out []span
	i, j := 0, 0
	for i < len(x) && j < len(y) {
		a, b := later(x[i].a, y[j].a), earlier(x[i].b, y[j].b)
		if b.After(a) {
			out = append(out, span{a, b})
		}
		if x[i].b.Before(y[j].b) {
			i++
		} else {
			j++
		}
	}
	return out
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func earlier(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// ---------- computation ----------

// tracked is an object with its outage and maintenance spans (merged, unclipped).
type tracked struct {
	obj      Object
	since    time.Time // monitored since
	down     []span
	maint    []span
	nAlerts  int
	tenant   string
	site     string
	hostName string // maintenance scope
}

// measure computes the times of an object within [a, b).
func (t *tracked) measure(a, b time.Time) (measured, maint, down, maintDown time.Duration) {
	a = later(a, t.since)
	if !b.After(a) {
		return
	}
	measured = b.Sub(a)
	m := clip(t.maint, a, b)
	d := clip(t.down, a, b)
	maint = total(m)
	md := total(intersect(d, m))
	return measured, maint, total(d) - md, md
}

func percent(measured, maint, down time.Duration) *float64 {
	base := measured - maint
	if base <= 0 {
		return nil
	}
	v := 100 * float64(base-down) / float64(base)
	return &v
}

func met(avail *float64, target float64) *bool {
	if avail == nil {
		return nil
	}
	ok := *avail >= target
	return &ok
}

// outageStart is when the outage behind an alert began. host_down fires only after the system has been silent
// for the rule's threshold (minutes), which the alert records.
func outageStart(a store.Alert) time.Time {
	if a.RuleKind == ruleHostDown && a.Threshold != nil && *a.Threshold > 0 {
		return a.StartedAt.Add(-time.Duration(*a.Threshold * float64(time.Minute)))
	}
	return a.StartedAt
}

func outageEnd(a store.Alert, now time.Time) time.Time {
	if a.ResolvedAt != nil {
		return *a.ResolvedAt
	}
	return now
}

// Compute builds the report of one tenant.
func Compute(in Input) Report {
	loc := in.Location
	if loc == nil {
		loc = time.UTC
	}
	end := earlier(in.To, in.Now) // nothing is measured in the future
	if end.Before(in.From) {
		end = in.From
	}
	r := Report{Tenant: in.Tenant, Name: in.Name, From: in.From, To: in.To, SLATarget: in.SLATarget,
		Systems: []Object{}, Devices: []Object{}, Checks: []Object{}, Incidents: []Incident{}, Maintenance: []Maintenance{}, Days: []Day{}}

	// objects
	deviceNames := map[string]bool{}
	var objs []*tracked
	for _, d := range in.Devices {
		if d.TenantSlug != in.Tenant || !d.Enabled {
			continue
		}
		deviceNames[strings.ToLower(d.Name)] = true
		objs = append(objs, &tracked{obj: Object{Kind: KindDevice, Name: d.Name, Site: d.Site, Detail: d.Address},
			since: d.CreatedAt, tenant: in.Tenant, site: d.Site, hostName: d.Name})
	}
	for _, h := range in.Hosts {
		if h.Tenant != in.Tenant || h.OS == "network" || deviceNames[strings.ToLower(h.Host)] {
			continue
		}
		objs = append(objs, &tracked{obj: Object{Kind: KindSystem, Name: h.Host, Site: h.Site, Detail: h.OS, HostID: h.ID},
			since: h.FirstSeen, tenant: in.Tenant, site: h.Site, hostName: h.Host})
	}
	for _, c := range in.Checks {
		if c.TenantSlug != in.Tenant || !c.Enabled {
			continue
		}
		// checks belong to no site or system: only maintenance of the whole tenant applies
		objs = append(objs, &tracked{obj: Object{Kind: KindCheck, Name: c.Name, Detail: strings.TrimSpace(c.Type + " " + c.Target)},
			since: c.CreatedAt, tenant: in.Tenant})
	}
	byKey := map[string]*tracked{}
	for _, o := range objs {
		byKey[o.obj.Kind+"|"+strings.ToLower(o.obj.Name)] = o
	}

	// maintenance per object, and the tenant's windows for the list
	for _, w := range in.Windows {
		if w.Tenant != "" && w.Tenant != in.Tenant {
			continue
		}
		for _, o := range objs {
			if w.Covers(o.tenant, o.site, o.hostName) {
				o.maint = append(o.maint, span{w.StartsAt, w.EndsAt})
			}
		}
		s := clip([]span{{w.StartsAt, w.EndsAt}}, in.From, in.To)
		if len(s) == 0 {
			continue
		}
		scope := w.Host
		if scope == "" {
			scope = w.Site
		}
		r.Maintenance = append(r.Maintenance, Maintenance{Scope: scope, Reason: w.Reason, Start: w.StartsAt, End: w.EndsAt,
			DurationSec: int64(s[0].dur().Seconds())})
	}

	// outages
	for _, a := range in.Alerts {
		if a.Tenant != in.Tenant || a.FiringAt == nil {
			continue
		}
		var kind, name string
		switch a.RuleKind {
		case ruleHostDown:
			if deviceNames[strings.ToLower(a.Host)] {
				continue // the collector polling the device stopped reporting: not an outage of the device
			}
			kind, name = KindSystem, a.Host
		case ruleDeviceDown:
			kind, name = KindDevice, a.Host
		case ruleCheckFailed:
			kind, name = KindCheck, a.Subject
		default:
			continue
		}
		start, stop := outageStart(a), outageEnd(a, in.Now)
		if !stop.After(start) {
			continue
		}
		part := clip([]span{{start, stop}}, in.From, end)
		if len(part) == 0 {
			continue // outside the measured part of the period
		}
		inc := Incident{Kind: kind, Object: name, Severity: a.Severity, Start: start, End: a.ResolvedAt,
			DurationSec: int64(stop.Sub(start).Seconds())}
		if o := byKey[kind+"|"+strings.ToLower(name)]; o != nil {
			o.down = append(o.down, span{start, stop})
			o.nAlerts++
			mm := merge(o.maint)
			overlap := total(intersect(part, mm))
			inc.Maintenance = overlap > 0
			inc.DowntimeSec = int64((part[0].dur() - overlap).Seconds())
		} else {
			// object no longer monitored (removed or disabled): listed, but without an availability
			inc.DowntimeSec = int64(part[0].dur().Seconds())
		}
		r.Incidents = append(r.Incidents, inc)
	}
	sort.SliceStable(r.Incidents, func(i, j int) bool { return r.Incidents[i].Start.Before(r.Incidents[j].Start) })

	// availability per object and tenant
	var sumBase, sumDown time.Duration
	for _, o := range objs {
		o.down, o.maint = merge(o.down), merge(o.maint)
		measured, maint, down, maintDown := o.measure(in.From, end)
		o.obj.MeasuredSec = int64(measured.Seconds())
		o.obj.MaintenanceSec = int64(maint.Seconds())
		o.obj.DowntimeSec = int64(down.Seconds())
		o.obj.MaintenanceDownSec = int64(maintDown.Seconds())
		o.obj.Incidents = o.nAlerts
		o.obj.Availability = percent(measured, maint, down)
		o.obj.SLAMet = met(o.obj.Availability, in.SLATarget)
		if in.ObjectDays {
			o.obj.Days = []Day{}
			eachDay(in.From, in.To, loc, func(day, next time.Time) {
				measured, maint, dn, _ := o.measure(day, earlier(next, end))
				o.obj.Days = append(o.obj.Days, Day{Date: day.In(loc).Format("2006-01-02"), Availability: percent(measured, maint, dn),
					DowntimeSec: int64(dn.Seconds())})
			})
		}
		if o.obj.Availability != nil {
			sumBase += measured - maint
			sumDown += down
			r.Summary.Objects++
			if !*o.obj.SLAMet {
				r.Summary.Missed++
			}
		}
		r.Summary.DowntimeSec += o.obj.DowntimeSec
		r.Summary.MaintenanceSec += o.obj.MaintenanceSec
		switch o.obj.Kind {
		case KindSystem:
			r.Systems = append(r.Systems, o.obj)
		case KindDevice:
			r.Devices = append(r.Devices, o.obj)
		case KindCheck:
			r.Checks = append(r.Checks, o.obj)
		}
	}
	for _, l := range [][]Object{r.Systems, r.Devices, r.Checks} {
		sort.SliceStable(l, func(i, j int) bool { return strings.ToLower(l[i].Name) < strings.ToLower(l[j].Name) })
	}
	r.Summary.Incidents = len(r.Incidents)
	r.Availability = percent(sumBase, 0, sumDown)
	r.SLAMet = met(r.Availability, in.SLATarget)

	// availability per day (local days of the report's time zone)
	eachDay(in.From, in.To, loc, func(day, next time.Time) {
		var base, down time.Duration
		for _, o := range objs {
			measured, maint, dn, _ := o.measure(day, earlier(next, end))
			if measured > maint {
				base += measured - maint
				down += dn
			}
		}
		r.Days = append(r.Days, Day{Date: day.In(loc).Format("2006-01-02"), Availability: percent(base, 0, down), DowntimeSec: int64(down.Seconds())})
	})
	return r
}

// eachDay calls fn for every local day of [from, to) with the start of the day and of the next one (at most to).
func eachDay(from, to time.Time, loc *time.Location, fn func(day, next time.Time)) {
	for day := from; day.Before(to); {
		y, m, d := day.In(loc).Date()
		next := time.Date(y, m, d+1, 0, 0, 0, 0, loc)
		if next.After(to) {
			next = to
		}
		fn(day, next)
		day = next
	}
}
