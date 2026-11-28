// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package alerting

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"ironwatch/internal/store"
	"ironwatch/internal/upstream"
)

// vmSource queries a real VictoriaMetrics, limited to one tenant.
type vmSource struct {
	base, tenant string
}

func (v *vmSource) Query(ctx context.Context, q string) ([]upstream.Sample, error) {
	u := v.base + "/api/v1/query?" + url.Values{"query": {q}, "extra_filters[]": {`{tenant="` + v.tenant + `"}`}}.Encode()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var body struct {
		Status string `json:"status"`
		Error  string `json:"error"`
		Data   struct {
			Result []struct {
				Metric map[string]string `json:"metric"`
				Value  [2]any            `json:"value"`
			} `json:"result"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, err
	}
	if body.Status != "success" {
		return nil, fmt.Errorf("query failed: %s", body.Error)
	}
	var out []upstream.Sample
	for _, r := range body.Data.Result {
		f, _ := strconv.ParseFloat(r.Value[1].(string), 64)
		out = append(out, upstream.Sample{Labels: r.Metric, Value: f})
	}
	return out, nil
}

func (v *vmSource) Hosts(context.Context) ([]upstream.Host, error)    { return nil, nil }
func (v *vmSource) Status(context.Context) []upstream.ComponentStatus { return nil }

// TestBaselineInVictoriaMetrics runs the baseline queries against a real VictoriaMetrics (opt-in, e.g.
// IRONWATCH_TEST_VM_URL=http://localhost:8428): the rule queries must parse, and a system with eight days of
// history at 20 must be unusual at 85, while a system with two days of history stays quiet.
func TestBaselineInVictoriaMetrics(t *testing.T) {
	base := strings.TrimRight(os.Getenv("IRONWATCH_TEST_VM_URL"), "/")
	if base == "" {
		t.Skip("IRONWATCH_TEST_VM_URL not set")
	}
	src := &vmSource{base: base, tenant: fmt.Sprintf("t%d", time.Now().UnixNano())}
	ctx := context.Background()

	// every rule query and its history query is valid MetricsQL
	for kind, br := range baselineRules {
		for _, q := range []string{br.Query, BaselineQuery(br.Query)} {
			if _, err := src.Query(ctx, q); err != nil {
				t.Fatalf("%s: %v\n%s", kind, err, q)
			}
		}
	}

	// a gauge every 5 minutes: "old" for 8 days (20, the last 20 minutes 85), "young" for 2 days (always 95)
	now := time.Now().Truncate(time.Minute)
	var b strings.Builder
	for ago := 8 * 24 * time.Hour; ago >= 0; ago -= 5 * time.Minute {
		ts := now.Add(-ago).UnixMilli()
		v := 20.0
		if ago <= 20*time.Minute {
			v = 85
		}
		fmt.Fprintf(&b, "iw_baseline_test{tenant=%q,site=\"hq\",host=\"old\"} %g %d\n", src.tenant, v, ts)
		if ago <= 2*24*time.Hour {
			fmt.Fprintf(&b, "iw_baseline_test{tenant=%q,site=\"hq\",host=\"young\"} 95 %d\n", src.tenant, ts)
		}
	}
	resp, err := http.Post(base+"/api/v1/import/prometheus", "text/plain", strings.NewReader(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		t.Fatalf("import: %s", resp.Status)
	}
	if resp, err := http.Get(base + "/internal/force_flush"); err == nil {
		resp.Body.Close()
	}

	const kind = "test_baseline"
	baselineRules[kind] = BaselineRule{Query: `max by (tenant, site, host) (iw_baseline_test)`, Unit: "%", MinDelta: 20}
	t.Cleanup(func() { delete(baselineRules, kind) })
	v, err := baselineViolations(ctx, src, store.Rule{Kind: kind, Threshold: 2}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(v) != 1 || v[0].Host != "old" || v[0].Value != 85 || v[0].Baseline == nil || *v[0].Baseline < 19 || *v[0].Baseline > 21 {
		t.Fatalf("%+v", v)
	}
}
