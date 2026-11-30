// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package alerting

import (
	"context"
	"strings"
	"time"

	"ironwatch/internal/store"
	"ironwatch/internal/upstream"
)

// Follow-on faults: when a system fails, the systems that depend on it fail too – the containers of a Proxmox node,
// the VMs of an ESXi host, the devices a site collector polls. Only the cause is notified; the other alerts are
// marked as follow-on faults and notified only if they outlast the cause.

// Dependency sources, as shown in the UI.
const (
	DepManual    = "manual"
	DepProxmox   = "proxmox"
	DepVSphere   = "vsphere"
	DepCollector = "collector"
)

// Guests of the Proxmox and vSphere packages; the last hour, so the mapping is still known while the node (or the
// API) is down.
const (
	depProxmoxQuery = `max by (tenant, host, name, node) (last_over_time(pve_guest_info{template!="1"}[1h]))`
	depVSphereQuery = `max by (tenant, host, name, esx) (last_over_time(govc_vm_memory_bytes[1h]))`
)

// maxDepth limits chains of dependencies (and breaks cycles an administrator may set up).
const maxDepth = 8

// SystemKey identifies a system: tenant and host name (compared case-insensitively).
type SystemKey struct{ Tenant, Host string }

func keyOf(tenant, host string) SystemKey { return SystemKey{tenant, strings.ToLower(host)} }

// Parent is the system another one depends on.
type Parent struct {
	Tenant string `json:"tenant"`
	Host   string `json:"host"`
	Source string `json:"source"` // manual, proxmox, vsphere, collector
}

// Cause is "tenant/host" of a failed parent, as stored in alerts.caused_by.
func (p Parent) Cause() string { return p.Tenant + "/" + p.Host }

// DependencyStore is what Dependencies reads from the database.
type DependencyStore interface {
	ListDevices(ctx context.Context) ([]store.Device, error)
	ListExtensionInstances(ctx context.Context) ([]store.ExtensionInstance, error)
}

// QueryFunc runs an instant query.
type QueryFunc func(ctx context.Context, q string) ([]upstream.Sample, error)

// Dependencies maps every system with a known parent to that parent. Set by an administrator (wins), guests of a
// Proxmox node or ESXi host, and devices and package instances polled by a site collector. Parents are systems of
// the host registry; a guest whose node has no Ironwatch agent depends on the Proxmox or vCenter system itself.
func Dependencies(ctx context.Context, st DependencyStore, query QueryFunc, hosts []store.HostRecord) (map[SystemKey]Parent, error) {
	byName := map[string][]store.HostRecord{}
	for _, h := range hosts {
		n := strings.ToLower(h.Host)
		byName[n] = append(byName[n], h)
		if short, _, ok := strings.Cut(n, "."); ok {
			byName[short] = append(byName[short], h)
		}
	}
	// find resolves a name (also a short name or FQDN) to one system, preferring the given tenant
	find := func(name, tenant string) (store.HostRecord, bool) {
		n := strings.ToLower(strings.TrimSpace(name))
		if n == "" {
			return store.HostRecord{}, false
		}
		cands := byName[n]
		if len(cands) == 0 {
			if short, _, ok := strings.Cut(n, "."); ok {
				cands = byName[short]
			}
		}
		var same []store.HostRecord
		for _, c := range cands {
			if c.Tenant == tenant {
				same = append(same, c)
			}
		}
		switch {
		case len(same) == 1:
			return same[0], true
		case len(same) == 0 && len(cands) == 1:
			return cands[0], true
		}
		return store.HostRecord{}, false // unknown or ambiguous
	}

	out := map[SystemKey]Parent{}
	set := func(child SystemKey, p Parent) {
		if child != keyOf(p.Tenant, p.Host) {
			out[child] = p
		}
	}
	guests := func(q, parentLabel, source string) error {
		samples, err := query(ctx, q)
		if err != nil {
			return err
		}
		for _, s := range samples {
			l := s.Labels
			child, ok := find(l["name"], l["tenant"])
			if !ok {
				continue
			}
			p := Parent{Tenant: l["tenant"], Host: l["host"], Source: source}
			if node, ok := find(l[parentLabel], l["tenant"]); ok {
				p.Tenant, p.Host = node.Tenant, node.Host
			}
			set(keyOf(child.Tenant, child.Host), p)
		}
		return nil
	}
	if err := guests(depProxmoxQuery, "node", DepProxmox); err != nil {
		return nil, err
	}
	if err := guests(depVSphereQuery, "esx", DepVSphere); err != nil {
		return nil, err
	}

	devices, err := st.ListDevices(ctx)
	if err != nil {
		return nil, err
	}
	for _, d := range devices {
		if d.Collector != "" && d.Enabled {
			set(keyOf(d.TenantSlug, d.Name), Parent{Tenant: d.TenantSlug, Host: d.Collector, Source: DepCollector})
		}
	}
	instances, err := st.ListExtensionInstances(ctx)
	if err != nil {
		return nil, err
	}
	for _, i := range instances {
		if i.Collector != "" && i.Enabled {
			set(keyOf(i.TenantSlug, i.Name), Parent{Tenant: i.TenantSlug, Host: i.Collector, Source: DepCollector})
		}
	}

	for _, h := range hosts {
		if h.ParentHost != "" {
			set(keyOf(h.Tenant, h.Host), Parent{Tenant: h.ParentTenant, Host: h.ParentHost, Source: DepManual})
		}
	}
	return out, nil
}

// downKinds are the alerts that mean a system as a whole is down.
var downKinds = map[string]bool{KindHostDown: true, KindDeviceDown: true}

// DownSystems are the systems that are down now: no data for longer than the online threshold, or an open
// (also still pending) "not reachable" / "not responding" alert.
func DownSystems(hosts []store.HostRecord, open []store.Alert, now time.Time) map[SystemKey]bool {
	down := map[SystemKey]bool{}
	for _, h := range hosts {
		if now.Sub(h.LastSeen) > upstream.OnlineThreshold {
			down[keyOf(h.Tenant, h.Host)] = true
		}
	}
	for _, a := range open {
		if downKinds[a.RuleKind] && a.Status != "resolved" {
			down[keyOf(a.Tenant, a.Host)] = true
		}
	}
	return down
}

// CauseOf returns the topmost failed ancestor of a system (the root cause), if any.
func CauseOf(k SystemKey, deps map[SystemKey]Parent, down map[SystemKey]bool) (Parent, bool) {
	var cause Parent
	found := false
	for range maxDepth {
		p, ok := deps[k]
		if !ok {
			break
		}
		pk := keyOf(p.Tenant, p.Host)
		if down[pk] {
			cause, found = p, true
		}
		k = pk
	}
	return cause, found
}

// updateCauses marks open alerts whose system depends on a failed system as follow-on faults, and clears the mark
// when the cause is gone. Marked alerts are not notified (see dispatch); if they outlast the cause they are.
func (e *Engine) updateCauses(ctx context.Context, hosts []store.HostRecord, now time.Time) error {
	open, err := e.st.OpenAlerts(ctx)
	if err != nil {
		return err
	}
	deps, err := Dependencies(ctx, e.st, func(ctx context.Context, q string) ([]upstream.Sample, error) { return e.src.Query(ctx, q) }, hosts)
	if err != nil {
		return err
	}
	down := DownSystems(hosts, open, now)
	for _, a := range open {
		var cause *string
		if a.Host != "" && a.Tenant != PlatformTenant {
			if p, ok := CauseOf(keyOf(a.Tenant, a.Host), deps, down); ok {
				c := p.Cause()
				cause = &c
			}
		}
		if (cause == nil) != (a.CausedBy == nil) || (cause != nil && *cause != *a.CausedBy) {
			if err := e.st.SetAlertCause(ctx, a.ID, cause); err != nil {
				return err
			}
			if cause != nil {
				e.log.Info("follow-on fault, not notified", "rule", a.RuleKind, "tenant", a.Tenant, "host", a.Host, "cause", *cause)
			}
		}
	}
	return nil
}

// Reaches reports whether the chain of parents starting at from (from itself included) arrives at target. Setting
// target as the parent of child is a cycle exactly when Reaches(deps, target, child): an outage anywhere in the
// cycle would mark every alert in it as a follow-on fault, and none would be notified.
func Reaches(deps map[SystemKey]Parent, from, target SystemKey) bool {
	k := SystemKey{Tenant: from.Tenant, Host: strings.ToLower(from.Host)}
	target.Host = strings.ToLower(target.Host)
	for range maxDepth + 1 {
		if k == target {
			return true
		}
		p, ok := deps[k]
		if !ok {
			return false
		}
		k = keyOf(p.Tenant, p.Host)
	}
	return false
}
