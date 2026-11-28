// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"math"
	"sort"

	"ironwatch/internal/upstream"
)

// Docker containers on a host (agent module "docker", cAdvisor series): running containers, and
// containers that ran within the last 24 hours but are gone now (stopped or removed).
var containerQueries = map[string]string{
	"ct_running": `max by (name, image, compose_project, compose_service) (container_last_seen{name!=""})`,
	"ct_gone": `max by (name, image, compose_project, compose_service) (last_over_time(container_last_seen{name!=""}[24h]))
  unless on (name) max by (name) (container_last_seen{name!=""})`,
	"ct_cpu":   `100 * sum by (name) (rate(container_cpu_usage_seconds_total{name!=""}[5m]))`,
	"ct_mem":   `max by (name) (container_memory_working_set_bytes{name!=""})`,
	"ct_limit": `max by (name) (container_spec_memory_limit_bytes{name!=""} > 0)`,
	"ct_start": `max by (name) (container_start_time_seconds{name!=""})`,
}

type containerRow struct {
	Name    string `json:"name"`
	Image   string `json:"image"`
	Project string `json:"project,omitempty"`
	Service string `json:"service,omitempty"`
	Running bool   `json:"running"`
	// CPUPct is the share of one CPU core (can exceed 100 on several cores).
	CPUPct        *float64 `json:"cpuPct"`
	MemoryBytes   *float64 `json:"memoryBytes"`
	MemLimitBytes *float64 `json:"memoryLimitBytes"`
	// StartedAt (running) or LastSeen (gone), Unix seconds.
	StartedAt *float64 `json:"startedAt"`
	LastSeen  *float64 `json:"lastSeen"`
}

func containers(inst map[string][]upstream.Sample) []containerRow {
	rows := map[string]*containerRow{}
	add := func(s upstream.Sample, running bool) {
		n := s.Labels["name"]
		if n == "" || (rows[n] != nil && rows[n].Running) {
			return
		}
		r := &containerRow{Name: n, Image: s.Labels["image"], Project: s.Labels["compose_project"], Service: s.Labels["compose_service"], Running: running}
		if !running {
			v := math.Round(s.Value)
			r.LastSeen = &v
		}
		rows[n] = r
	}
	for _, s := range inst["ct_running"] {
		add(s, true)
	}
	for _, s := range inst["ct_gone"] {
		add(s, false)
	}
	for name, set := range map[string]func(*containerRow, float64){
		"ct_cpu":   func(r *containerRow, v float64) { v = round2(v); r.CPUPct = &v },
		"ct_mem":   func(r *containerRow, v float64) { r.MemoryBytes = &v },
		"ct_limit": func(r *containerRow, v float64) { r.MemLimitBytes = &v },
		"ct_start": func(r *containerRow, v float64) { v = math.Round(v); r.StartedAt = &v },
	} {
		for _, s := range inst[name] {
			if r := rows[s.Labels["name"]]; r != nil && r.Running {
				set(r, s.Value)
			}
		}
	}
	out := make([]containerRow, 0, len(rows))
	for _, r := range rows {
		out = append(out, *r)
	}
	// stopped first (they need attention), then by Compose project and name
	sort.Slice(out, func(i, j int) bool {
		if out[i].Running != out[j].Running {
			return !out[i].Running
		}
		if out[i].Project != out[j].Project {
			return out[i].Project < out[j].Project
		}
		return out[i].Name < out[j].Name
	})
	return out
}
