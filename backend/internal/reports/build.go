// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package reports

import (
	"context"
	"time"

	"ironwatch/internal/store"
)

// Target is a tenant to report on with its SLA target.
type Target struct {
	Slug, Name string
	SLATarget  float64
}

// TargetsOf turns report settings into targets.
func TargetsOf(list []store.ReportSettings) []Target {
	out := make([]Target, 0, len(list))
	for _, s := range list {
		out = append(out, Target{Slug: s.TenantSlug, Name: s.TenantName, SLATarget: s.SLATarget})
	}
	return out
}

// Build loads the data of the given tenants for [from, to) and computes their reports. The caller decides which
// tenants may be reported on (tenant restrictions of the user); nothing of other tenants is loaded into a report.
func Build(ctx context.Context, st *store.Store, targets []Target, from, to, now time.Time, loc *time.Location) ([]Report, error) {
	return build(ctx, st, targets, from, to, now, loc, false)
}

// BuildObjectDays is Build with the availability per day of every object (for status pages).
func BuildObjectDays(ctx context.Context, st *store.Store, targets []Target, from, to, now time.Time, loc *time.Location) ([]Report, error) {
	return build(ctx, st, targets, from, to, now, loc, true)
}

func build(ctx context.Context, st *store.Store, targets []Target, from, to, now time.Time, loc *time.Location, objectDays bool) ([]Report, error) {
	out := []Report{}
	if len(targets) == 0 {
		return out, nil
	}
	slugs := make([]string, 0, len(targets))
	for _, t := range targets {
		slugs = append(slugs, t.Slug)
	}
	hosts, err := st.ListHosts(ctx)
	if err != nil {
		return nil, err
	}
	devices, err := st.ListDevices(ctx)
	if err != nil {
		return nil, err
	}
	checks, err := st.ListChecks(ctx)
	if err != nil {
		return nil, err
	}
	alerts, err := st.OutageAlerts(ctx, slugs, OutageRules, from, to)
	if err != nil {
		return nil, err
	}
	windows, err := st.MaintenanceBetween(ctx, from, to)
	if err != nil {
		return nil, err
	}
	for _, t := range targets {
		out = append(out, Compute(Input{
			Tenant: t.Slug, Name: t.Name, SLATarget: t.SLATarget, From: from, To: to, Now: now, Location: loc,
			Hosts: hosts, Devices: devices, Checks: checks, Alerts: alerts, Windows: windows, ObjectDays: objectDays,
		}))
	}
	return out, nil
}
