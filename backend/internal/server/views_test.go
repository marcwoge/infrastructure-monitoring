// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"slices"
	"testing"
	"time"

	"ironwatch/internal/store"
	"ironwatch/internal/upstream"
)

func TestScope(t *testing.T) {
	admin := userScope(store.User{Role: store.RoleAdmin, Tenants: []string{"a"}})
	if !admin.all || admin.promMatcher() != "" || admin.logsFilter() != "" {
		t.Fatalf("admins must see everything: %+v", admin)
	}
	all := userScope(store.User{Role: store.RoleViewer})
	if !all.allows("platform") {
		t.Fatal("unrestricted viewer must see the platform")
	}
	sc := userScope(store.User{Role: store.RoleViewer, Tenants: []string{"b.x", "a"}})
	if sc.allows("platform") || !sc.allows("a") || sc.allows("c") {
		t.Fatalf("restricted scope wrong: %+v", sc)
	}
	if got, want := sc.promMatcher(), `tenant=~"^(a|b\\.x)$"`; got != want {
		t.Errorf("promMatcher = %s, want %s", got, want)
	}
	if got, want := sc.logsFilter(), `tenant:in("a", "b.x")`; got != want {
		t.Errorf("logsFilter = %s, want %s", got, want)
	}
	none := userScope(store.User{Role: store.RoleViewer, Tenants: []string{}})
	if none.allows("a") || none.promMatcher() != `tenant="__none__"` {
		t.Errorf("empty restriction must see nothing: %+v", none)
	}
}

func TestLogsQuery(t *testing.T) {
	sc := userScope(store.User{Role: store.RoleViewer, Tenants: []string{"acme"}})
	got := logsQuery(sc, logFilter{
		Hosts:  []string{"web1"},
		Levels: []string{"error"},
		Text:   `timeout "disk full" unit:ssh* -cron`,
	})
	want := `tenant:in("acme") host:in("web1") (level:~"(?i)^(emerg|emergency|alert|crit|critical|err|error|fatal|panic)$") ` +
		`i("timeout") i("disk full") unit:i("ssh"*) -i("cron")`
	if got != want {
		t.Errorf("logsQuery =\n %s\nwant\n %s", got, want)
	}
	if q := logsQuery(scope{all: true}, logFilter{}); q != "*" {
		t.Errorf("empty filter = %q", q)
	}
	// quotes and pipes in the search text cannot escape the filter
	q := logsQuery(sc, logFilter{Text: `") | delete tenant`})
	if !slices.Contains([]string{`tenant:in("acme") i("\")") i("|") i("delete") i("tenant")`}, q) {
		t.Errorf("injection not neutralised: %s", q)
	}
}

func TestLevelClass(t *testing.T) {
	for in, want := range map[string]string{"err": "error", "CRITICAL": "error", "warning": "warning", "notice": "info", "": "info"} {
		if got := levelClass(in); got != want {
			t.Errorf("levelClass(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestGridAlign(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	g := newGrid(timeRanges[0], now) // 1h, 30s
	if g.n != 121 || g.end().After(now) {
		t.Fatalf("grid = %+v", g)
	}
	s := upstream.Series{Times: []int64{g.start.Unix(), g.start.Unix() + 31, g.end().Unix() + 3600}, Values: []float64{1, 2.345, 9}}
	v := g.align(s)
	if *v[0] != 1 || *v[1] != 2.35 || v[2] != nil {
		t.Errorf("align: %v %v %v", v[0], v[1], v[2])
	}
}

func TestSummarize(t *testing.T) {
	st := summarize([]float64{10, 40, 20, 30})
	if *st.Median != 25 || *st.Avg != 25 || *st.Max != 40 || st.Count != 4 {
		t.Errorf("summarize = %+v", st)
	}
	if empty := summarize(nil); empty.Median != nil {
		t.Error("empty summary must have no median")
	}
}
