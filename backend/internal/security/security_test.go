// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package security

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestBucket(t *testing.T) {
	for level, want := range map[int]string{0: LevelLow, 6: LevelLow, 7: LevelMedium, 11: LevelMedium, 12: LevelHigh, 14: LevelHigh, 15: LevelCritical, 16: LevelCritical} {
		if got := Bucket(level); got != want {
			t.Errorf("level %d: %s, want %s", level, got, want)
		}
	}
	if got := normalizeTime("2026-11-23T14:33:55.123+0000"); got != "2026-11-23T14:33:55.123+00:00" {
		t.Errorf("normalizeTime: %s", got)
	}
}

func TestEventsAndVulnerabilities(t *testing.T) {
	var bodies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, _ := r.BasicAuth(); u != "admin" || p != "pw" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var b map[string]any
		_ = json.NewDecoder(r.Body).Decode(&b)
		bodies = append(bodies, b)
		switch {
		case strings.HasPrefix(r.URL.Path, "/wazuh-alerts-*/_search"):
			fmt.Fprint(w, `{"hits":{"total":{"value":2},"hits":[
				{"_source":{"timestamp":"2026-11-23T14:33:55.123+0000","agent":{"id":"001","name":"pve01"},"rule":{"level":10,"id":"5763","description":"sshd: brute force trying to get access to the system.","groups":["sshd","authentication_failures"],"mitre":{"id":["T1110"],"tactic":["Credential Access"]}},"location":"journald","full_log":"Failed password for root"}},
				{"_source":{"timestamp":"2026-11-23T14:30:00.000+0000","agent":{"id":"002","name":"srv-01"},"rule":{"level":3,"id":"5501","description":"PAM: Login session opened."}}}]}}`)
		case strings.HasPrefix(r.URL.Path, "/wazuh-states-vulnerabilities-*/_search"):
			fmt.Fprint(w, `{"aggregations":{"count":{"value":2},"cves":{"buckets":[
				{"key":"CVE-2026-0002","score":{"value":5.3},"severity":{"buckets":[{"key":"Medium"}]},"agents":{"buckets":[{"key":["002","srv-01"],"key_as_string":"002|srv-01"}]},"packages":{"buckets":[{"key":["vim","2:9.1"],"key_as_string":"vim|2:9.1"}]},"reference":{"buckets":[]},"published":{"value_as_string":"2026-01-02T00:00:00.000Z"}},
				{"key":"CVE-2026-0001","score":{"value":9.8},"severity":{"buckets":[{"key":"Critical"}]},"agents":{"buckets":[{"key":["003","proxy-01"]},{"key":["002","srv-01"]}]},"packages":{"buckets":[{"key":["linux-image-amd64","6.1.0-1"]}]},"reference":{"buckets":[{"key":"https://nvd.nist.gov/vuln/detail/CVE-2026-0001"}]},"published":{"value_as_string":"2026-03-04T00:00:00.000Z"}}]}}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c, err := New(Config{IndexerURL: srv.URL, IndexerUser: "admin", IndexerPassword: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Now()

	ev, total, err := c.Events(ctx, EventQuery{AgentIDs: []string{"001", "002"}, MinLevel: 3, From: now.Add(-time.Hour), To: now})
	if err != nil || total != 2 || len(ev) != 2 {
		t.Fatalf("%v %d %+v", err, total, ev)
	}
	if e := ev[0]; e.Severity != LevelMedium || e.Mitre[0] != "T1110" || e.Time.IsZero() || e.Agent != "pve01" || e.AgentID != "001" {
		t.Errorf("%+v", e)
	}
	filter := fmt.Sprint(bodies[0]["query"])
	if !strings.Contains(filter, "agent.id:[001 002]") || !strings.Contains(filter, "rule.level:map[gte:3]") ||
		!strings.Contains(filter, "must_not:[map[term:map[rule.groups:vulnerability-detector]]]") {
		t.Errorf("filter: %s", filter)
	}
	// an empty agent list (user without systems) must not query everything
	if ev, total, _ := c.Events(ctx, EventQuery{AgentIDs: []string{}, From: now, To: now}); len(ev) != 0 || total != 0 || len(bodies) != 1 {
		t.Error("empty scope queried the indexer")
	}

	v, n, err := c.Vulnerabilities(ctx, VulnQuery{Severities: []string{"critical", "pending"}})
	if err != nil || n != 2 || len(v) != 2 {
		t.Fatalf("%v %d %+v", err, n, v)
	}
	if v[0].ID != "CVE-2026-0001" || v[0].Severity != "critical" || v[0].Packages[0] != "linux-image-amd64 6.1.0-1" || len(v[0].Agents) != 2 || v[0].Agents[1] != "srv-01" || v[0].AgentIDs[1] != "002" || v[0].Published != "2026-03-04" {
		t.Errorf("critical first: %+v", v[0])
	}
}

// TestLive runs against a real Wazuh stack when IRONWATCH_LIVE_INDEXER is set (e.g. inside the stack network):
// IRONWATCH_LIVE_INDEXER=https://wazuh.indexer:9200 IRONWATCH_LIVE_CA=… IRONWATCH_LIVE_PASSWORD_FILE=…
// and optionally IRONWATCH_LIVE_API=https://wazuh.manager:55000 IRONWATCH_LIVE_API_PASSWORD_FILE=….
func TestLive(t *testing.T) {
	url := os.Getenv("IRONWATCH_LIVE_INDEXER")
	if url == "" {
		t.Skip("IRONWATCH_LIVE_INDEXER not set")
	}
	read := func(env string) string {
		b, err := os.ReadFile(os.Getenv(env))
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(b))
	}
	cfg := Config{IndexerURL: url, IndexerUser: "admin", IndexerPassword: read("IRONWATCH_LIVE_PASSWORD_FILE"), IndexerCAFile: os.Getenv("IRONWATCH_LIVE_CA")}
	if api := os.Getenv("IRONWATCH_LIVE_API"); api != "" {
		cfg.APIURL, cfg.APIUser, cfg.APIPassword, cfg.APIInsecureTLS = api, "wazuh-wui", read("IRONWATCH_LIVE_API_PASSWORD_FILE"), true
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, now := context.Background(), time.Now()
	q := EventQuery{From: now.Add(-24 * time.Hour), To: now, Limit: 3, MinLevel: 5}
	ev, total, err := c.Events(ctx, q)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("events ≥5 in 24h: %d, newest: %+v", total, ev)
	st, err := c.Stats(ctx, q, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("stats: total %d bySeverity %v agents %d topRules %d buckets %d", st.Total, st.BySeverity, len(st.ByAgent), len(st.TopRules), len(st.Times))
	if len(st.TopRules) > 0 {
		t.Logf("top rule: %+v", st.TopRules[0])
	}
	rh, err := c.Recent(ctx, 10, now.Add(-24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("rule hits ≥10 in 24h: %d", len(rh))
	vs, err := c.VulnSummary(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("vuln summary: %+v", vs)
	v, n, err := c.Vulnerabilities(ctx, VulnQuery{Severities: []string{"critical"}, Limit: 3})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("critical CVEs: %d, first: %+v", n, v)
	if _, n2, err := c.Vulnerabilities(ctx, VulnQuery{Text: "openssl", Limit: 1}); err != nil {
		t.Fatal(err)
	} else {
		t.Logf("CVEs matching openssl: %d", n2)
	}
	if cfg.APIURL != "" {
		ag, err := c.Agents(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("agents: %d, first: %+v", len(ag), ag[0])
	}
	_ = io.Discard
}

func TestParseCondition(t *testing.T) {
	cases := []struct{ cond, status, version string }{
		{"Package less than 0.84", "fixed", "0.84"},
		{"Package less than 2.36-9+deb12u10", "fixed", "2.36-9+deb12u10"},
		{"Package greater than or equal to 1.2.0 and less than 1.4.3", "fixed", "1.4.3"},
		{"Package less than 2015-05-13", "fixed", ""},
		{"Package less than or equal to 24.18.0", "unknown", "24.18.0"},
		{"Package greater than or equal to 1.0 and less than or equal to 1.9", "unknown", "1.9"},
		{"Package equal to 2.10.91.91", "unknown", ""},
		{"Package unfixed", "open", ""},
		{"Package default status", "unknown", ""},
		{"", "unknown", ""},
	}
	for _, c := range cases {
		r := ParseCondition("pkg", c.cond)
		if r.Status != c.status || r.Version != c.version || r.Package != "pkg" {
			t.Errorf("%q: %+v", c.cond, r)
		}
	}
}

func TestAgentVulnsPages(t *testing.T) {
	var afters []any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Aggs struct {
				Pairs struct {
					Composite map[string]any `json:"composite"`
				} `json:"pairs"`
			} `json:"aggs"`
		}
		_ = json.NewDecoder(r.Body).Decode(&b)
		after := b.Aggs.Pairs.Composite["after"]
		afters = append(afters, after)
		switch after {
		case nil:
			fmt.Fprint(w, `{"aggregations":{"pairs":{"after_key":{"agent":"001","cve":"CVE-2","sev":"High"},"buckets":[
				{"key":{"agent":"001","cve":"CVE-1","sev":"Critical"}},{"key":{"agent":"001","cve":"CVE-2","sev":"High"}}]}}}`)
		default:
			fmt.Fprint(w, `{"aggregations":{"pairs":{"buckets":[{"key":{"agent":"002","cve":"CVE-3","sev":null}}]}}}`)
		}
	}))
	defer srv.Close()
	c, err := New(Config{IndexerURL: srv.URL, IndexerUser: "admin", IndexerPassword: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	list, complete, err := c.AgentVulns(context.Background(), []string{"001", "002"}, []string{"critical", "high"}, []string{"CVE-3"})
	if err != nil || !complete {
		t.Fatal(err, complete)
	}
	want := []AgentVuln{{"001", "CVE-1", "critical"}, {"001", "CVE-2", "high"}, {"002", "CVE-3", "pending"}}
	if !reflect.DeepEqual(list, want) || len(afters) != 2 {
		t.Errorf("list %v after %v", list, afters)
	}
}
