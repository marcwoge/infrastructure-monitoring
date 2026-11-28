// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

// Package lifecycle combines the software inventory of the security module (Wazuh syscollector) with the
// lifecycle data of endoflife.date: which operating systems and software releases no longer get (or will soon no
// longer get) security updates.
package lifecycle

import (
	"context"
	"sort"
	"strings"
	"time"

	"ironwatch/internal/security"
	"ironwatch/internal/threatintel"
)

// Source is the part of the security module the evaluation needs.
type Source interface {
	Systems(ctx context.Context, agentIDs []string) ([]security.SystemOS, error)
	Packages(ctx context.Context, agentIDs, prefixes, names []string) ([]security.Package, error)
}

// Item is the support state of the operating system or one product release on one system.
type Item struct {
	AgentID   string                 `json:"agentId"`
	Agent     string                 `json:"agent"`
	Kind      string                 `json:"kind"`    // os, software
	Name      string                 `json:"name"`    // as installed, e.g. "Debian GNU/Linux 12 (bookworm)"
	Version   string                 `json:"version"` // installed version (software)
	Lifecycle *threatintel.Lifecycle `json:"lifecycle"`
}

// Subject names the product release, e.g. "Debian 12 (Bookworm)", ".NET 8.0".
func (i Item) Subject() string {
	if i.Lifecycle == nil {
		return i.Name
	}
	l := i.Lifecycle
	if strings.HasPrefix(strings.ToLower(l.CycleLabel), strings.ToLower(l.ProductLabel)) {
		return l.CycleLabel
	}
	return l.ProductLabel + " " + l.CycleLabel
}

// Evaluate returns one item per system for its operating system (Lifecycle nil when unknown) and one per tracked
// software release (only those with lifecycle data). agentIDs nil = all systems.
func Evaluate(ctx context.Context, src Source, intel *threatintel.Store, agentIDs []string, now time.Time) ([]Item, error) {
	systems, err := src.Systems(ctx, agentIDs)
	if err != nil {
		return nil, err
	}
	var out []Item
	for _, s := range systems {
		it := Item{AgentID: s.AgentID, Agent: s.Agent, Kind: "os", Name: osName(s)}
		if l, ok := intel.OSLifecycle(threatintel.OSInfo{Name: s.Name, Platform: s.Platform, Version: s.Version, Major: s.Major, Minor: s.Minor}, now); ok {
			it.Lifecycle = &l
		}
		out = append(out, it)
	}
	prefixes, names := threatintel.PackageQuery()
	pkgs, err := src.Packages(ctx, agentIDs, prefixes, names)
	if err != nil {
		return nil, err
	}
	seen := map[string]int{} // agent|product|cycle → index in out (one item per release, e.g. x64 and x86 runtimes)
	for _, p := range pkgs {
		product, cycles := threatintel.PackageCandidates(p.Name, p.Version)
		if product == "" {
			continue
		}
		l, ok := intel.Lifecycle(product, cycles, now)
		if !ok {
			continue
		}
		key := p.AgentID + "|" + product + "|" + l.Cycle
		if i, dup := seen[key]; dup {
			if len(p.Name) < len(out[i].Name) { // "Python 3.14.6 (64-bit)" rather than its documentation package
				out[i].Name, out[i].Version = p.Name, p.Version
			}
			continue
		}
		seen[key] = len(out)
		out = append(out, Item{AgentID: p.AgentID, Agent: p.Agent, Kind: "software", Name: p.Name, Version: p.Version, Lifecycle: &l})
	}
	sort.SliceStable(out, func(i, j int) bool { return less(out[i], out[j]) })
	return out, nil
}

var statusRank = map[string]int{"eol": 0, "soon": 1, "supported": 2}

// less orders by urgency: ended support first, then the nearest end of support.
func less(a, b Item) bool {
	ra, rb := rank(a), rank(b)
	if ra != rb {
		return ra < rb
	}
	da, db := days(a), days(b)
	if da != db {
		return da < db
	}
	return strings.ToLower(a.Agent) < strings.ToLower(b.Agent)
}

func rank(i Item) int {
	if i.Lifecycle == nil {
		return 3
	}
	return statusRank[i.Lifecycle.Status]
}

func days(i Item) int {
	if i.Lifecycle == nil || i.Lifecycle.DaysLeft == nil {
		return 1 << 30
	}
	return *i.Lifecycle.DaysLeft
}

func osName(s security.SystemOS) string {
	switch {
	case s.Full != "":
		return s.Full
	case s.Version != "" && !strings.Contains(s.Name, s.Version):
		return s.Name + " " + s.Version
	}
	return s.Name
}
