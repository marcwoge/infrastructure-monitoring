// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"ironwatch/internal/config"
	"ironwatch/internal/store"
	"ironwatch/internal/upstream"
)

// TestDashboardFilterVictoriaMetrics runs crafted panel queries against VictoriaMetrics
// (IRONWATCH_TEST_VICTORIAMETRICS_URL, e.g. http://127.0.0.1:8428; skipped without it) with the filter of a user
// restricted to one tenant: none of them may return series of another tenant.
func TestDashboardFilterVictoriaMetrics(t *testing.T) {
	vm := os.Getenv("IRONWATCH_TEST_VICTORIAMETRICS_URL")
	if vm == "" {
		t.Skip("IRONWATCH_TEST_VICTORIAMETRICS_URL not set")
	}
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	suffix := hex.EncodeToString(b)
	mine, theirs := "dash-a-"+suffix, "dash-b-"+suffix
	metric := "iwtest_dash_" + suffix
	now := time.Now().Add(-2 * time.Minute).Truncate(time.Second)
	var body strings.Builder
	for at := now.Add(-30 * time.Minute); !at.After(now); at = at.Add(time.Minute) {
		fmt.Fprintf(&body, "%s{tenant=%q,host=\"web1\"} 1 %d\n", metric, mine, at.UnixMilli())
		fmt.Fprintf(&body, "%s{tenant=%q,host=\"secret\"} 1000 %d\n", metric, theirs, at.UnixMilli())
	}
	resp, err := http.Post(vm+"/api/v1/import/prometheus", "text/plain", strings.NewReader(body.String()))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		t.Fatalf("import: HTTP %d", resp.StatusCode)
	}
	if resp, err := http.Get(vm + "/internal/force_flush"); err == nil {
		resp.Body.Close()
	}

	client := upstream.New(config.Config{VictoriaMetricsURL: vm})
	user := store.User{ID: 1, Role: store.RoleOperator, Tenants: []string{mine}}
	ctx := context.Background()

	// wait until the data is searchable (without restriction)
	for try := 0; ; try++ {
		res, err := client.QueryFiltered(ctx, "count("+metric+")", "")
		if err == nil && len(res) == 1 && res[0].Value == 2 {
			break
		}
		if try == 40 {
			t.Fatalf("imported data not searchable: %v %v", res, err)
		}
		time.Sleep(250 * time.Millisecond)
	}

	sumOf := func(q, filter string) (float64, []string) {
		t.Helper()
		res, err := client.QueryFiltered(ctx, q, filter)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		var total float64
		var hosts []string
		for _, s := range res {
			total += s.Value
			hosts = append(hosts, s.Labels["host"])
		}
		sort.Strings(hosts)
		return total, hosts
	}
	own := dashboardFilter(user, "")
	for _, q := range []string{
		metric,
		metric + `{tenant="` + theirs + `"}`,
		metric + `{tenant=~".+"}`,
		`{__name__=~"iwtest_dash_` + suffix + `"}`,
		`sum(` + metric + `)`,
		`label_replace(` + metric + `, "tenant", "` + mine + `", "tenant", ".*")`,
		`max_over_time(` + metric + `{tenant="` + theirs + `"}[10m:1m])`,
		metric + ` or on() ` + metric + `{tenant="` + theirs + `"}`,
	} {
		if total, hosts := sumOf(q, own); total > 1 || strings.Contains(strings.Join(hosts, ","), "secret") {
			t.Errorf("%s: sum %v hosts %v – data of another tenant", q, total, hosts)
		}
	}
	if total, _ := sumOf(`sum(`+metric+`)`, own); total != 1 {
		t.Errorf("own data: sum %v, want 1", total)
	}
	// a dashboard of a tenant the user may not see shows nothing
	if total, hosts := sumOf(metric, dashboardFilter(user, theirs)); total != 0 || len(hosts) != 0 {
		t.Errorf("dashboard of another tenant: %v %v", total, hosts)
	}
	// the guided queries keep working under the filter
	gm, _ := guidedMetricByID("load1")
	if _, err := client.QueryFiltered(ctx, gm.query(hostSelector([]string{"web1"})), own); err != nil {
		t.Errorf("guided query: %v", err)
	}
}
