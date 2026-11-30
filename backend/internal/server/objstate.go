// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"context"
	"strings"
	"time"

	"ironwatch/internal/notify"
	"ironwatch/internal/reports"
	"ironwatch/internal/store"
)

// States of monitored objects and of status page components, as shown to customers and the public.
const (
	stateOperational   = "operational"
	stateDegraded      = "degraded"
	statePartialOutage = "partial_outage"
	stateMajorOutage   = "major_outage"
	stateMaintenance   = "maintenance"
	stateUnknown       = "unknown" // object no longer monitored (removed, renamed or disabled)
)

// stateRank orders states by severity (higher = worse) for the overall state of a page.
var stateRank = map[string]int{stateUnknown: 0, stateOperational: 1, stateMaintenance: 2, stateDegraded: 3, statePartialOutage: 4, stateMajorOutage: 5}

// Alert rules standing for an outage of the object itself (as in the availability reports).
const (
	ruleHostDown    = "host_down"
	ruleDeviceDown  = "device_down"
	ruleCheckFailed = "check_failed"
)

// tenantObjects is the current state of the monitored objects of some tenants: what the portal and the status
// pages are computed from. Names are compared case-insensitively (keys are lower case).
type tenantObjects struct {
	hosts   map[string]map[string]store.HostRecord // tenant -> name -> system
	devices map[string]map[string]store.Device
	checks  map[string]map[string]store.Check
	alerts  []store.Alert             // firing alerts of the tenants
	maint   []store.MaintenanceWindow // windows not ended yet (all tenants; see Covers)
	now     time.Time
}

func lower(s string) string { return strings.ToLower(s) }

// loadObjects loads the objects of the tenants allowed by sc.
func (s *Server) loadObjects(ctx context.Context, sc scope, now time.Time) (*tenantObjects, error) {
	o := &tenantObjects{hosts: map[string]map[string]store.HostRecord{}, devices: map[string]map[string]store.Device{},
		checks: map[string]map[string]store.Check{}, now: now}
	devices, err := s.opt.Store.ListDevices(ctx)
	if err != nil {
		return nil, err
	}
	for _, d := range devices {
		if d.Enabled && sc.allows(d.TenantSlug) {
			put(o.devices, d.TenantSlug, d.Name, d)
		}
	}
	hosts, err := s.opt.Store.ListHosts(ctx)
	if err != nil {
		return nil, err
	}
	for _, h := range hosts {
		// devices are polled by collectors and registered as systems with os "network" (see reports.Compute)
		if !sc.allows(h.Tenant) || h.OS == "network" {
			continue
		}
		if _, isDevice := o.devices[h.Tenant][lower(h.Host)]; isDevice {
			continue
		}
		put(o.hosts, h.Tenant, h.Host, h)
	}
	checks, err := s.opt.Store.ListChecks(ctx)
	if err != nil {
		return nil, err
	}
	for _, c := range checks {
		if c.Enabled && sc.allows(c.TenantSlug) {
			put(o.checks, c.TenantSlug, c.Name, c)
		}
	}
	alerts, err := s.opt.Store.OpenAlerts(ctx)
	if err != nil {
		return nil, err
	}
	for _, a := range alerts {
		if a.FiringAt != nil && sc.allows(a.Tenant) {
			o.alerts = append(o.alerts, a)
		}
	}
	if o.maint, err = s.opt.Store.MaintenanceSince(ctx, now); err != nil {
		return nil, err
	}
	return o, nil
}

func put[T any](m map[string]map[string]T, tenant, name string, v T) {
	if m[tenant] == nil {
		m[tenant] = map[string]T{}
	}
	m[tenant][lower(name)] = v
}

// exists reports whether the object is monitored, and its site.
func (o *tenantObjects) exists(tenant string, m store.StatusMember) (site string, ok bool) {
	switch m.Kind {
	case reports.KindSystem:
		h, ok := o.hosts[tenant][lower(m.Name)]
		return h.Site, ok
	case reports.KindDevice:
		d, ok := o.devices[tenant][lower(m.Name)]
		return d.Site, ok
	case reports.KindCheck:
		_, ok := o.checks[tenant][lower(m.Name)]
		return "", ok
	}
	return "", false
}

// degradingRules are the alert rules that impair the availability of a system or device without being its outage:
// a service, container, database or proxy backend down, a VM without heartbeat, many failing web requests. Other
// rules (vulnerabilities, certificates, disks, logs, resources …) never change the state shown to customers and on
// status pages, so they cannot reveal anything there either.
var degradingRules = map[string]bool{
	"service_down": true, "container_down": true, "database_down": true, "proxy_backend_down": true,
	"proxy_server_down": true, "vm_heartbeat": true, "web_errors": true,
}

// alertAffects reports whether an alert concerns the availability of the object: outage says whether it stands for
// its outage (otherwise it degrades the object).
func alertAffects(a store.Alert, tenant string, m store.StatusMember) (affects, outage bool) {
	if a.Tenant != tenant {
		return false, false
	}
	switch m.Kind {
	case reports.KindCheck:
		if a.RuleKind == ruleCheckFailed && lower(a.Subject) == lower(m.Name) {
			return true, true
		}
	case reports.KindSystem, reports.KindDevice:
		if lower(a.Host) != lower(m.Name) {
			return false, false
		}
		if (m.Kind == reports.KindSystem && a.RuleKind == ruleHostDown) || (m.Kind == reports.KindDevice && a.RuleKind == ruleDeviceDown) {
			return true, true
		}
		return degradingRules[a.RuleKind], false
	}
	return false, false
}

// windowCovers reports whether a maintenance window applies to the object. Checks belong to no site or system:
// only windows of the whole tenant (or of everything) apply to them, as in the availability reports.
func windowCovers(w store.MaintenanceWindow, tenant, site string, m store.StatusMember) bool {
	if m.Kind == reports.KindCheck {
		return w.Tenant == "" || (w.Tenant == tenant && w.Site == "" && w.Host == "")
	}
	return w.Covers(tenant, site, m.Name)
}

// memberState is the state of one object: maintenance first (its alerts are silenced), then outage, then any
// other firing warning or critical alert of the object.
func (o *tenantObjects) memberState(tenant string, m store.StatusMember) string {
	site, ok := o.exists(tenant, m)
	if !ok {
		return stateUnknown
	}
	for _, w := range o.maint {
		if w.Active(o.now) && windowCovers(w, tenant, site, m) {
			return stateMaintenance
		}
	}
	state := stateOperational
	for _, a := range o.alerts {
		affects, outage := alertAffects(a, tenant, m)
		switch {
		case !affects:
		case outage:
			return stateMajorOutage
		case a.Severity == string(notify.SeverityWarning) || a.Severity == string(notify.SeverityCritical):
			state = stateDegraded
		}
	}
	return state
}

// componentState combines the states of the members: an outage of all of them is a major outage, of some a
// partial one.
func componentState(states []string) string {
	known, out, degraded, maint := 0, 0, 0, 0
	for _, st := range states {
		switch st {
		case stateUnknown:
			continue
		case stateMajorOutage:
			out++
		case stateDegraded:
			degraded++
		case stateMaintenance:
			maint++
		}
		known++
	}
	switch {
	case known == 0:
		return stateUnknown
	case out == known:
		return stateMajorOutage
	case out > 0:
		return statePartialOutage
	case degraded > 0:
		return stateDegraded
	case maint > 0:
		return stateMaintenance
	}
	return stateOperational
}

// worstState is the overall state of several components (unknown ones do not count).
func worstState(states []string) string {
	worst := stateUnknown
	for _, st := range states {
		if stateRank[st] > stateRank[worst] {
			worst = st
		}
	}
	return worst
}
