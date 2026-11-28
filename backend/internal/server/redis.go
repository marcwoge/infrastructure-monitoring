// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"math"
	"sort"

	"ironwatch/internal/upstream"
)

// redisQueries read the state of the Redis instances of a system (agent module "redis", one instance label per
// module); all come from INFO, which the exporter reads with a minimal ACL user.
var redisQueries = map[string]string{
	"rd_up":       `max by (instance) (redis_up)`,
	"rd_info":     `max by (instance, redis_version, role, maxmemory_policy) (redis_instance_info)`,
	"rd_uptime":   `max by (instance) (redis_uptime_in_seconds)`,
	"rd_mem":      `max by (instance) (redis_memory_used_bytes)`,
	"rd_max":      `max by (instance) (redis_memory_max_bytes)`,
	"rd_clients":  `max by (instance) (redis_connected_clients)`,
	"rd_keys":     `sum by (instance) (redis_db_keys)`,
	"rd_evicted":  `sum by (instance) (rate(redis_evicted_keys_total[5m]))`,
	"rd_replicas": `max by (instance) (redis_connected_slaves)`,
	"rd_persist":  `min by (instance) ({__name__=~"redis_rdb_last_bgsave_status|redis_aof_last_write_status|redis_aof_last_bgrewrite_status"})`,
}

// redisCharts are the Redis diagrams of the detail page (empty without Redis, then hidden).
func redisCharts(win string) []chartDef {
	return []chartDef{
		{id: "redis_memory", unit: "bytes", label: "instance", query: `max by (instance) (redis_memory_used_bytes)`},
		{id: "redis_clients", unit: "count", label: "instance", query: `max by (instance) (redis_connected_clients)`},
		{id: "redis_ops", unit: "rps", label: "instance", query: `sum by (instance) (rate(redis_commands_processed_total[` + win + `]))`},
	}
}

type redisRow struct {
	Instance string `json:"instance"`
	Up       bool   `json:"up"`
	Version  string `json:"version,omitempty"`
	Role     string `json:"role,omitempty"` // master | slave
	// Policy is maxmemory-policy (noeviction refuses writes when the memory is full).
	Policy         string   `json:"policy,omitempty"`
	UptimeSeconds  *float64 `json:"uptimeSeconds"`
	MemoryBytes    *float64 `json:"memoryBytes"`
	MaxMemoryBytes *float64 `json:"maxMemoryBytes"` // nil: no limit (maxmemory 0)
	Clients        *float64 `json:"clients"`
	Keys           *float64 `json:"keys"`
	EvictedPerSec  *float64 `json:"evictedPerSec"`
	Replicas       *float64 `json:"replicas"`
	// PersistenceOK: the last RDB snapshot and AOF write succeeded (nil: unknown).
	PersistenceOK *bool `json:"persistenceOk"`
}

func redisInstances(inst map[string][]upstream.Sample) []redisRow {
	rows := map[string]*redisRow{}
	get := func(name string) *redisRow {
		if rows[name] == nil {
			rows[name] = &redisRow{Instance: name}
		}
		return rows[name]
	}
	for _, smp := range inst["rd_up"] {
		get(smp.Labels["instance"]).Up = smp.Value >= 1
	}
	for _, smp := range inst["rd_info"] {
		r := get(smp.Labels["instance"])
		r.Version, r.Role, r.Policy = smp.Labels["redis_version"], smp.Labels["role"], smp.Labels["maxmemory_policy"]
	}
	for name, set := range map[string]func(*redisRow, float64){
		"rd_uptime":   func(r *redisRow, v float64) { v = math.Round(v); r.UptimeSeconds = &v },
		"rd_mem":      func(r *redisRow, v float64) { r.MemoryBytes = &v },
		"rd_max":      func(r *redisRow, v float64) { r.MaxMemoryBytes = &v },
		"rd_clients":  func(r *redisRow, v float64) { r.Clients = &v },
		"rd_keys":     func(r *redisRow, v float64) { r.Keys = &v },
		"rd_evicted":  func(r *redisRow, v float64) { v = round2(v); r.EvictedPerSec = &v },
		"rd_replicas": func(r *redisRow, v float64) { r.Replicas = &v },
		"rd_persist":  func(r *redisRow, v float64) { ok := v >= 1; r.PersistenceOK = &ok },
	} {
		for _, smp := range inst[name] {
			set(get(smp.Labels["instance"]), smp.Value)
		}
	}
	out := make([]redisRow, 0, len(rows))
	for _, r := range rows {
		if r.MaxMemoryBytes != nil && *r.MaxMemoryBytes <= 0 {
			r.MaxMemoryBytes = nil
		}
		if !r.Up {
			// values of an unreachable instance are stale (the exporter sends only redis_up = 0)
			*r = redisRow{Instance: r.Instance}
		}
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Instance < out[j].Instance })
	return out
}
