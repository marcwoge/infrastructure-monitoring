// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package alerting

import (
	"context"
	"sort"
	"strings"

	"ironwatch/internal/store"
	"ironwatch/internal/upstream"
)

// KindServiceDown: a systemd unit failed, or a Windows service set to start automatically is not running.
const KindServiceDown = "service_down"

// Service states shown in the UI.
const (
	SvcRunning  = "running"  // active / running
	SvcStarting = "starting" // activating, reloading, start/stop pending
	SvcFailed   = "failed"   // systemd unit failed, or Windows auto-start service not running
	SvcInactive = "inactive" // not running on purpose (oneshot units, manual or disabled services)
)

// Queries for the service states of all systems (each series is one service in its current state).
const (
	svcLinuxQuery   = `node_systemd_unit_state == 1`
	svcWinState     = `windows_service_state == 1`
	svcWinStartMode = `windows_service_start_mode == 1`
	svcWinInfo      = `windows_service_info`
	// share of the last 7 days a Windows service was running: services that start on demand ("trigger start",
	// e.g. RemoteRegistry) are stopped most of the time, although set to start automatically
	svcWinUsual = `avg_over_time(windows_service_state{state="running"}[7d])`
)

// svcWinUsualRunning: a Windows service that ran at least this share of the last 7 days normally runs.
const svcWinUsualRunning = 0.5

// ServiceState is one service on one system.
type ServiceState struct {
	Tenant      string `json:"tenant"`
	Host        string `json:"host"`
	OS          string `json:"os"`
	Name        string `json:"name"`
	DisplayName string `json:"displayName,omitempty"`
	State       string `json:"state"`
	Raw         string `json:"raw"`                 // state as reported (active, failed, stopped, …)
	StartMode   string `json:"startMode,omitempty"` // Windows: auto, manual, disabled, …
	Ignored     bool   `json:"ignored,omitempty"`
	// DefaultIgnored: ignored by Ironwatch itself (see defaultIgnored), not by an administrator.
	DefaultIgnored bool `json:"defaultIgnored,omitempty"`
}

// defaultIgnored: units that only order the boot ("wait until the network is online"). They fail on systems whose
// network they do not manage – e.g. systemd-networkd-wait-online in LXC containers – without anything being broken.
func defaultIgnored(os, name string) bool {
	return os == "linux" && strings.HasSuffix(name, "-wait-online.service")
}

// Problem reports whether the service needs attention (failed and not ignored).
func (s ServiceState) Problem() bool { return s.State == SvcFailed && !s.Ignored }

// ServiceQuery runs an instant query (optionally restricted to tenants by the caller).
type ServiceQuery func(ctx context.Context, q string) ([]upstream.Sample, error)

// ServiceStates collects the services of all systems, marks ignored ones and sorts problems first.
func ServiceStates(ctx context.Context, query ServiceQuery, ignores []store.ServiceIgnore) ([]ServiceState, error) {
	res := map[string][]upstream.Sample{}
	for _, q := range []string{svcLinuxQuery, svcWinState, svcWinStartMode, svcWinInfo, svcWinUsual} {
		s, err := query(ctx, q)
		if err != nil {
			return nil, err
		}
		res[q] = s
	}
	ignored := map[string]bool{}
	for _, i := range ignores {
		ignored[ignoreKey(i.Tenant, i.Host, i.Service)] = true
	}
	key := func(l map[string]string) string { return l["tenant"] + "\x00" + l["host"] + "\x00" + l["name"] }

	var out []ServiceState
	for _, smp := range res[svcLinuxQuery] {
		l := smp.Labels
		st := SvcInactive
		switch l["state"] {
		case "active":
			st = SvcRunning
		case "failed":
			st = SvcFailed
		case "activating", "reloading":
			st = SvcStarting
		}
		out = append(out, ServiceState{Tenant: l["tenant"], Host: l["host"], OS: "linux", Name: l["name"], State: st, Raw: l["state"]})
	}
	mode, display, usual := map[string]string{}, map[string]string{}, map[string]float64{}
	for _, smp := range res[svcWinUsual] {
		usual[key(smp.Labels)] = smp.Value
	}
	for _, smp := range res[svcWinStartMode] {
		mode[key(smp.Labels)] = smp.Labels["start_mode"]
	}
	for _, smp := range res[svcWinInfo] {
		display[key(smp.Labels)] = smp.Labels["display_name"]
	}
	for _, smp := range res[svcWinState] {
		l := smp.Labels
		k, raw := key(l), l["state"]
		st := SvcInactive
		switch {
		case raw == "running":
			st = SvcRunning
		case strings.HasSuffix(raw, "pending"):
			st = SvcStarting
		case mode[k] == "auto" && usual[k] >= svcWinUsualRunning:
			st = SvcFailed // set to start automatically and normally running, but stopped
		}
		out = append(out, ServiceState{Tenant: l["tenant"], Host: l["host"], OS: "windows", Name: l["name"], DisplayName: display[k],
			State: st, Raw: raw, StartMode: mode[k]})
	}
	for i := range out {
		out[i].DefaultIgnored = defaultIgnored(out[i].OS, out[i].Name)
		out[i].Ignored = out[i].DefaultIgnored || ignored[ignoreKey(out[i].Tenant, out[i].Host, out[i].Name)]
	}
	rank := map[string]int{SvcFailed: 0, SvcStarting: 1, SvcRunning: 2, SvcInactive: 3}
	sort.SliceStable(out, func(a, b int) bool {
		x, y := out[a], out[b]
		if x.Problem() != y.Problem() {
			return x.Problem()
		}
		if rank[x.State] != rank[y.State] {
			return rank[x.State] < rank[y.State]
		}
		if x.Host != y.Host {
			return x.Host < y.Host
		}
		return x.Name < y.Name
	})
	return out, nil
}

func ignoreKey(tenant, host, service string) string {
	return tenant + "\x00" + strings.ToLower(host) + "\x00" + service
}

// serviceViolations: failed services that are not ignored, one alert per system and service.
func serviceViolations(ctx context.Context, src Source, ignores []store.ServiceIgnore, hosts []store.HostRecord) ([]Violation, error) {
	states, err := ServiceStates(ctx, func(ctx context.Context, q string) ([]upstream.Sample, error) { return src.Query(ctx, q) }, ignores)
	if err != nil {
		return nil, err
	}
	site := map[string]string{}
	for _, h := range hosts {
		site[h.Tenant+"\x00"+h.Host] = h.Site
	}
	var out []Violation
	for _, s := range states {
		if !s.Problem() {
			continue
		}
		subject := s.Name
		if s.DisplayName != "" && !strings.Contains(s.DisplayName, s.Name) {
			subject = s.DisplayName + " (" + s.Name + ")"
		}
		out = append(out, Violation{Tenant: s.Tenant, Site: site[s.Tenant+"\x00"+s.Host], Host: s.Host, Subject: subject, Value: 1})
	}
	return out, nil
}
