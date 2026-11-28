// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package alerting

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"ironwatch/internal/notify"
	"ironwatch/internal/store"
	"ironwatch/internal/upstream"
)

// The fixtures in testdata are /metrics responses recorded from real HAProxy 3.2, Traefik 3.5 and Caddy 2.10
// instances (see the comment at the top of each file).
var proxyFixtures = []string{"haproxy", "traefik", "caddy"}

type fixtureSample struct {
	name   string
	labels map[string]string
	line   string // the line without its value
	value  float64
}

var (
	fixtureLine  = regexp.MustCompile(`^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{(.*)\})? (\S+)$`)
	fixtureLabel = regexp.MustCompile(`([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\]|\\.)*)"`)
)

func readFixture(t *testing.T, name string) []fixtureSample {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name + ".metrics")
	if err != nil {
		t.Fatal(err)
	}
	var out []fixtureSample
	for _, l := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		m := fixtureLine.FindStringSubmatch(l)
		if m == nil {
			t.Fatalf("%s: cannot parse %q", name, l)
		}
		v, err := strconv.ParseFloat(m[3], 64)
		if err != nil {
			t.Fatalf("%s: %q: %v", name, l, err)
		}
		s := fixtureSample{name: m[1], labels: map[string]string{}, line: strings.TrimSuffix(l, " "+m[3]), value: v}
		for _, p := range fixtureLabel.FindAllStringSubmatch(m[2], -1) {
			s.labels[p[1]] = p[2]
		}
		out = append(out, s)
	}
	return out
}

// proxyQueries are all queries over the reverse proxy metrics (alerts, charts, state).
func proxyQueries() map[string]string {
	return map[string]string{
		"backends":    proxyBackendQuery,
		"servers":     proxyServerQuery,
		"errorShare":  proxyErrorsQuery(),
		"requestRate": ProxyRequestRate("10m"),
		"errorRate":   ProxyErrorRate("10m"),
		"responses":   ProxyResponses("10m", false),
		"connections": ProxyConnections,
		"list":        ProxyServers,
	}
}

var (
	proxySelector = regexp.MustCompile(`\b((?:haproxy|traefik|caddy)_[a-z_]+)(\{[^}]*\})?`)
	labelMatcher  = regexp.MustCompile(`([a-z_]+)(=~|=)"([^"]*)"`)
)

// Every metric and label matcher in the queries must select series of the recorded responses: a misspelt name
// or label value would silently yield no data.
func TestProxyQueriesMatchRecordedMetrics(t *testing.T) {
	byName := map[string][]fixtureSample{}
	for _, f := range proxyFixtures {
		for _, s := range readFixture(t, f) {
			byName[s.name] = append(byName[s.name], s)
		}
	}
	// Traefik v2 names its open connections per entry point (the recording is v3)
	v2only := map[string]bool{"traefik_entrypoint_open_connections": true}
	for qname, q := range proxyQueries() {
		for _, m := range proxySelector.FindAllStringSubmatch(q, -1) {
			if v2only[m[1]] {
				continue
			}
			series := byName[m[1]]
			if len(series) == 0 {
				t.Errorf("%s: metric %s not in the recorded responses", qname, m[1])
				continue
			}
			matches := labelMatcher.FindAllStringSubmatch(m[2], -1)
			found := false
			for _, s := range series {
				ok := true
				for _, mm := range matches {
					v, has := s.labels[mm[1]]
					if mm[2] == "=" {
						ok = ok && has && v == mm[3]
					} else {
						ok = ok && has && regexp.MustCompile("^(?:"+mm[3]+")$").MatchString(v)
					}
				}
				if ok {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("%s: no recorded series matches %s%s", qname, m[1], m[2])
			}
		}
	}
	// labels the queries group by, join or list
	for metric, labels := range map[string][]string{
		"haproxy_backend_status":                    {"proxy", "state"},
		"haproxy_server_status":                     {"proxy", "server", "state"},
		"haproxy_frontend_http_responses_total":     {"proxy", "code"},
		"haproxy_process_build_info":                {"version"},
		"haproxy_process_start_time_seconds":        nil,
		"traefik_service_server_up":                 {"service", "url"},
		"traefik_entrypoint_requests_total":         {"code", "entrypoint"},
		"caddy_reverse_proxy_upstreams_healthy":     {"upstream"},
		"caddy_http_request_duration_seconds_count": {"server", "handler", "code"},
		"caddy_http_requests_total":                 {"server", "handler"},
		"caddy_http_requests_in_flight":             {"server", "handler"},
		"process_start_time_seconds":                nil, // Traefik and Caddy (Go process metrics)
	} {
		series := byName[metric]
		if len(series) == 0 {
			t.Errorf("%s not recorded", metric)
			continue
		}
		for _, l := range labels {
			if _, ok := series[0].labels[l]; !ok {
				t.Errorf("%s has no label %s", metric, l)
			}
		}
	}
	if n := len(byName["process_start_time_seconds"]); n != 2 {
		t.Errorf("process_start_time_seconds in %d recordings, want Traefik and Caddy", n)
	}
	// HAProxy 2.4+: one series per state, the current one is 1
	states := map[string]bool{}
	for _, s := range byName["haproxy_server_status"] {
		states[s.labels["state"]] = true
	}
	for _, st := range []string{"UP", "DOWN", "MAINT", "DRAIN", "NOLB"} {
		if !states[st] {
			t.Errorf("haproxy_server_status without state %s", st)
		}
	}
}

func TestProxyRules(t *testing.T) {
	src := &fakeSource{results: map[string][]upstream.Sample{
		proxyBackendQuery: {
			{Labels: map[string]string{"tenant": "acme", "site": "hq", "host": "lb1", "instance": "haproxy", "backend": "app"}, Value: 1},
			{Labels: map[string]string{"tenant": "acme", "site": "hq", "host": "lb1", "instance": "haproxy", "backend": "legacy"}, Value: 0},
		},
		proxyServerQuery: {
			{Labels: map[string]string{"tenant": "acme", "host": "lb1", "instance": "haproxy", "server": "app/app2"}, Value: 0},
			{Labels: map[string]string{"tenant": "acme", "host": "lb1", "instance": "haproxy", "server": "app/app1"}, Value: 1},
		},
		proxyErrorsQuery(): {
			{Labels: map[string]string{"tenant": "acme", "site": "hq", "host": "lb1", "instance": "edge"}, Value: 50.819},
			{Labels: map[string]string{"tenant": "acme", "host": "lb2", "instance": "traefik"}, Value: 2},
		},
	}}
	now := time.Now()
	run := func(kind string, threshold float64) []Violation {
		v, err := violations(context.Background(), src, store.Rule{Kind: kind, Threshold: threshold}, nil, now)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if v := run(KindProxyBackendDown, 0); len(v) != 1 || v[0].Subject != "legacy" || v[0].Site != "hq" {
		t.Errorf("backend down: %+v", v)
	}
	if v := run(KindProxyServerDown, 0); len(v) != 1 || v[0].Subject != "app/app2" {
		t.Errorf("server down: %+v", v)
	}
	// the 5xx share of the proxies joins the web server rule (no log source here)
	if v := run(KindWebErrors, 10); len(v) != 1 || v[0].Host != "lb1" || v[0].Subject != "edge" || v[0].Value != 50.8 {
		t.Errorf("5xx share: %+v", v)
	}
	if Unit(KindProxyBackendDown) != "" || Unit(KindProxyServerDown) != "" {
		t.Error("down rules have no threshold")
	}
	value := 0.0
	for kind, want := range map[string]string{
		KindProxyBackendDown: "lb1: Backend legacy des Reverse Proxys hat keinen verfügbaren Server",
		KindProxyServerDown:  "lb1: Server app/app2 hinter dem Reverse Proxy ist nicht verfügbar",
	} {
		subject := "legacy"
		if kind == KindProxyServerDown {
			subject = "app/app2"
		}
		m := Render("de", store.Alert{RuleKind: kind, Severity: "critical", Tenant: "acme", Host: "lb1", Subject: subject, Value: &value,
			StartedAt: now}, notify.StatusFiring, "Ironwatch", "", time.UTC, now)
		if !strings.Contains(m.Title, want) {
			t.Errorf("%s: %s", kind, m.Title)
		}
	}
}

// TestProxyQueriesInVictoriaMetrics evaluates the queries in a real VictoriaMetrics with the recorded responses
// (opt-in: IRONWATCH_TEST_VM_URL, e.g. http://localhost:8428). Each recording is imported twice, five minutes
// apart, with the counters at zero the first time – as if all recorded requests happened in between.
func TestProxyQueriesInVictoriaMetrics(t *testing.T) {
	base := strings.TrimRight(os.Getenv("IRONWATCH_TEST_VM_URL"), "/")
	if base == "" {
		t.Skip("IRONWATCH_TEST_VM_URL not set")
	}
	tenant := fmt.Sprintf("t%d", time.Now().UnixNano())
	now := time.Now()
	for _, f := range proxyFixtures {
		samples := readFixture(t, f)
		for i, ts := range []time.Time{now.Add(-6 * time.Minute), now.Add(-time.Minute)} {
			var b strings.Builder
			for _, s := range samples {
				v := s.value
				if i == 0 && regexp.MustCompile(`_(total|count|sum|bucket)$`).MatchString(s.name) {
					v = 0
				}
				fmt.Fprintf(&b, "%s %g\n", s.line, v)
			}
			b.WriteString("up 1\n")
			q := url.Values{"timestamp": {strconv.FormatInt(ts.UnixMilli(), 10)},
				"extra_label": {"tenant=" + tenant, "host=lb1", "instance=" + f, "webserver=" + f}}
			resp, err := http.Post(base+"/api/v1/import/prometheus?"+q.Encode(), "text/plain", strings.NewReader(b.String()))
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode/100 != 2 {
				t.Fatalf("import %s: %s", f, resp.Status)
			}
		}
	}
	if resp, err := http.Get(base + "/internal/force_flush"); err == nil {
		resp.Body.Close()
	}
	query := func(q string) map[string]float64 {
		t.Helper()
		// like the platform: restricted to the tenant (and system) with extra_filters
		resp, err := http.Get(base + "/api/v1/query?" + url.Values{"query": {q}, "time": {strconv.FormatInt(now.Unix(), 10)},
			"extra_filters[]": {`{tenant="` + tenant + `",host="lb1"}`}}.Encode())
		if err != nil {
			t.Fatal(err)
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
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil || body.Status != "success" {
			t.Fatalf("%s: %v %s", q, err, body.Error)
		}
		out := map[string]float64{}
		for _, r := range body.Data.Result {
			v, _ := strconv.ParseFloat(r.Value[1].(string), 64)
			key := []string{r.Metric["instance"]}
			for _, l := range []string{"backend", "proxy", "service", "server", "url", "upstream", "state"} {
				if r.Metric[l] != "" {
					key = append(key, l+"="+r.Metric[l])
				}
			}
			out[strings.Join(key, " ")] = math.Round(10*v) / 10
		}
		return out
	}
	check := func(name string, got, want map[string]float64) {
		t.Helper()
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%s:\n got %v\nwant %v", name, got, want)
		}
	}
	check("backends", query(proxyBackendQuery), map[string]float64{
		"haproxy backend=app": 1, "haproxy backend=legacy": 0, "traefik backend=app@file": 1, "traefik backend=legacy@file": 0})
	check("servers", query(proxyServerQuery), map[string]float64{
		"haproxy server=app/app1": 1, "haproxy server=app/app2": 0,
		"traefik server=app@file http://127.0.0.1:9": 0, "traefik server=app@file http://iw50-caddy:80": 1,
		"caddy server=127.0.0.1:9": 0, "caddy server=iw50-caddy:80": 1})
	// HAProxy: 31 of 62 responses 503 (one is the scrape of its exporter frontend), Traefik: 31 of 61;
	// Caddy: 90 of 220 (srv0) and 30 of 60 (srv1)
	check("error share", query(proxyErrorsQuery()), map[string]float64{"haproxy": 50, "traefik": 50.8, "caddy": 42.9})
	check("responses", query(ProxyResponses("10m", false)), map[string]float64{"haproxy": 62, "traefik": 61, "caddy": 280})
	check("connections", query(ProxyConnections), map[string]float64{"haproxy": 1, "traefik": 1, "caddy": 0})
	if got := query(ProxyErrorRate("10m")); len(got) != 3 || got["haproxy"] <= 0 || got["caddy"] <= 0 {
		t.Errorf("error rate: %v", got)
	}
	if got := query(ProxyRequestRate("10m")); len(got) != 3 || got["traefik"] <= 0 {
		t.Errorf("request rate: %v", got)
	}
	list := query(ProxyServers)
	if list["haproxy proxy=app server=app2 state=DOWN"] != 1 || list["haproxy proxy=app server=app1 state=UP"] != 1 ||
		list["haproxy proxy=legacy server=old1 state=DOWN"] != 1 ||
		list["traefik service=legacy@file url=http://127.0.0.1:9"] != 0 || list["caddy upstream=iw50-caddy:80"] != 1 || len(list) != 8 {
		t.Errorf("server list: %v", list)
	}
}
