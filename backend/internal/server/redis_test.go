// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"testing"

	"ironwatch/internal/upstream"
)

func TestRedisInstances(t *testing.T) {
	smp := func(instance string, v float64, kv ...string) upstream.Sample {
		l := map[string]string{"instance": instance}
		for i := 0; i < len(kv); i += 2 {
			l[kv[i]] = kv[i+1]
		}
		return upstream.Sample{Labels: l, Value: v}
	}
	inst := map[string][]upstream.Sample{
		"rd_up":       {smp("sessions", 1), smp("cache", 1), smp("gone", 0)},
		"rd_info":     {smp("cache", 1, "redis_version", "7.4.2", "role", "master", "maxmemory_policy", "allkeys-lru")},
		"rd_mem":      {smp("cache", 900), smp("sessions", 100), smp("gone", 5)},
		"rd_max":      {smp("cache", 1000), smp("sessions", 0)},
		"rd_keys":     {smp("cache", 42)},
		"rd_evicted":  {smp("cache", 0.123)},
		"rd_persist":  {smp("cache", 0), smp("sessions", 1)},
		"rd_replicas": {smp("cache", 2)},
	}
	rows := redisInstances(inst)
	if len(rows) != 3 || rows[0].Instance != "cache" || rows[1].Instance != "gone" || rows[2].Instance != "sessions" {
		t.Fatalf("%+v", rows)
	}
	c := rows[0]
	if !c.Up || c.Version != "7.4.2" || c.Role != "master" || c.Policy != "allkeys-lru" || *c.MemoryBytes != 900 ||
		*c.MaxMemoryBytes != 1000 || *c.Keys != 42 || *c.EvictedPerSec != 0.12 || *c.Replicas != 2 || *c.PersistenceOK {
		t.Errorf("%+v", c)
	}
	if g := rows[1]; g.Up || g.MemoryBytes != nil {
		t.Errorf("stale values of an unreachable instance: %+v", g)
	}
	if s := rows[2]; s.MaxMemoryBytes != nil || !*s.PersistenceOK {
		t.Errorf("maxmemory 0 means no limit: %+v", s)
	}
}
