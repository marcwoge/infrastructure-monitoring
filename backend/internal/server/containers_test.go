// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"testing"

	"ironwatch/internal/upstream"
)

func TestContainers(t *testing.T) {
	l := func(kv ...string) map[string]string {
		m := map[string]string{}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	inst := map[string][]upstream.Sample{
		"ct_running": {
			{Labels: l("name", "wiki-db-1", "image", "mariadb:10.11", "compose_project", "wiki", "compose_service", "db"), Value: 1},
			{Labels: l("name", "app", "image", "app:1"), Value: 1},
		},
		"ct_gone": {
			{Labels: l("name", "wiki-web-1", "image", "mediawiki:1.43", "compose_project", "wiki"), Value: 1795000000.4},
			{Labels: l("name", ""), Value: 1},
		},
		"ct_cpu":   {{Labels: l("name", "wiki-db-1"), Value: 12.345}, {Labels: l("name", "wiki-web-1"), Value: 99}},
		"ct_mem":   {{Labels: l("name", "wiki-db-1"), Value: 1 << 30}},
		"ct_limit": {{Labels: l("name", "app"), Value: 2 << 30}},
		"ct_start": {{Labels: l("name", "app"), Value: 1794000000}},
	}
	got := containers(inst)
	if len(got) != 3 {
		t.Fatalf("%+v", got)
	}
	gone := got[0]
	if gone.Name != "wiki-web-1" || gone.Running || gone.LastSeen == nil || *gone.LastSeen != 1795000000 || gone.CPUPct != nil {
		t.Errorf("stopped container first, without usage: %+v", gone)
	}
	// running: no project sorts before "wiki"
	if got[1].Name != "app" || !got[1].Running || got[1].StartedAt == nil || got[1].MemLimitBytes == nil {
		t.Errorf("%+v", got[1])
	}
	db := got[2]
	if db.Name != "wiki-db-1" || db.Service != "db" || db.CPUPct == nil || *db.CPUPct != 12.35 || db.MemoryBytes == nil {
		t.Errorf("%+v", db)
	}
}
