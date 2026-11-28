// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package upstream

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"ironwatch/internal/config"
)

func healthServer(status int) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte("OK"))
	}))
}

func wazuhServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/security/user/authenticate":
			u, p, ok := r.BasicAuth()
			if r.Method != http.MethodPost || !ok || u != "wazuh-wui" || p != "secret" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"data":{"token":"tok"},"error":0}`))
		case "/agents/summary/status":
			if r.Header.Get("Authorization") != "Bearer tok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"data":{"connection":{"active":2,"disconnected":1,"never_connected":0,"pending":0,"total":3}},"error":0}`))
		default:
			http.NotFound(w, r)
		}
	}))
}

func byID(sts []ComponentStatus) map[string]ComponentStatus {
	m := map[string]ComponentStatus{}
	for _, s := range sts {
		m[s.ID] = s
	}
	return m
}

func TestStatus(t *testing.T) {
	vm := healthServer(http.StatusOK)
	defer vm.Close()
	vl := healthServer(http.StatusServiceUnavailable)
	defer vl.Close()
	wz := wazuhServer(t)
	defer wz.Close()

	c := New(config.Config{
		VictoriaMetricsURL: vm.URL,
		VictoriaLogsURL:    vl.URL,
		Wazuh:              config.Wazuh{APIURL: wz.URL, User: "wazuh-wui", Password: "secret", InsecureTLS: true},
	})
	st := byID(c.Status(context.Background()))

	if st["victoriametrics"].State != StateUp {
		t.Errorf("vm: %+v", st["victoriametrics"])
	}
	if st["victorialogs"].State != StateDown || st["victorialogs"].Error == "" {
		t.Errorf("vl: %+v", st["victorialogs"])
	}
	w := st["wazuh"]
	if w.State != StateUp || w.Details["agents_active"] != 2 || w.Details["agents_total"] != 3 {
		t.Errorf("wazuh: %+v", w)
	}
}

func TestStatusWazuhWrongPassword(t *testing.T) {
	wz := wazuhServer(t)
	defer wz.Close()
	c := New(config.Config{Wazuh: config.Wazuh{APIURL: wz.URL, User: "wazuh-wui", Password: "wrong", InsecureTLS: true}})
	if st := byID(c.Status(context.Background()))["wazuh"]; st.State != StateDown {
		t.Fatalf("expected down, got %+v", st)
	}
}

func TestStatusWazuhRejectsSelfSignedByDefault(t *testing.T) {
	wz := wazuhServer(t)
	defer wz.Close()
	c := New(config.Config{Wazuh: config.Wazuh{APIURL: wz.URL, User: "wazuh-wui", Password: "secret"}})
	if st := byID(c.Status(context.Background()))["wazuh"]; st.State != StateDown {
		t.Fatalf("expected TLS failure, got %+v", st)
	}
}

// The manager API certificate is signed by the stack CA: with the CA file the check passes without the
// insecure switch.
func TestStatusWazuhVerifiesStackCA(t *testing.T) {
	wz := wazuhServer(t)
	defer wz.Close()
	ca := filepath.Join(t.TempDir(), "root-ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: wz.Certificate().Raw})
	if err := os.WriteFile(ca, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	c := New(config.Config{Wazuh: config.Wazuh{APIURL: wz.URL, User: "wazuh-wui", Password: "secret", IndexerCAFile: ca}})
	if st := byID(c.Status(context.Background()))["wazuh"]; st.State != StateUp {
		t.Fatalf("expected up with the stack CA, got %+v", st)
	}
}

func TestStatusWazuhDisabled(t *testing.T) {
	c := New(config.Config{VictoriaMetricsURL: "http://127.0.0.1:1", VictoriaLogsURL: "http://127.0.0.1:1"})
	if st := byID(c.Status(context.Background()))["wazuh"]; st.State != StateDisabled {
		t.Fatalf("not configured: expected disabled, got %+v", st)
	}

	wz := wazuhServer(t)
	defer wz.Close()
	c = New(config.Config{Wazuh: config.Wazuh{APIURL: wz.URL, User: "wazuh-wui", Password: "secret", InsecureTLS: true}})
	c.SetWazuhEnabled(false)
	if st := byID(c.Status(context.Background()))["wazuh"]; st.State != StateDisabled {
		t.Fatalf("switched off: expected disabled, got %+v", st)
	}
}

func TestHosts(t *testing.T) {
	now := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	recent := now.Add(-30 * time.Second).Unix()
	old := now.Add(-1 * time.Hour).Unix()

	vm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/query" || r.URL.Query().Get("query") != HostsQuery {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		fmt.Fprintf(w, `{"status":"success","data":{"resultType":"vector","result":[
			{"metric":{"tenant":"acme","site":"hq","host":"srv-b","os":"linux"},"value":[1,"%d"]},
			{"metric":{"tenant":"acme","site":"hq","host":"srv-a","os":"windows"},"value":[1,"%d"]}
		]}}`, old, recent)
	}))
	defer vm.Close()

	c := New(config.Config{VictoriaMetricsURL: vm.URL})
	c.now = func() time.Time { return now }
	hosts, err := c.Hosts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 2 || hosts[0].Host != "srv-a" || hosts[1].Host != "srv-b" {
		t.Fatalf("unexpected order/content: %+v", hosts)
	}
	if !hosts[0].Online || hosts[1].Online {
		t.Fatalf("online flags wrong: %+v", hosts)
	}
	if hosts[0].OS != "windows" || hosts[0].LastSeen.Unix() != recent {
		t.Fatalf("fields wrong: %+v", hosts[0])
	}
}

// An extension device counts as seen until its next poll: the query may return a time after now, Hosts caps it.
func TestHostsSeenUntilNextPoll(t *testing.T) {
	now := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	vm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"status":"success","data":{"resultType":"vector","result":[
			{"metric":{"tenant":"acme","host":"snipe-it"},"value":[1,"%d"]}]}}`, now.Add(3*time.Minute).Unix())
	}))
	defer vm.Close()
	c := New(config.Config{VictoriaMetricsURL: vm.URL})
	c.now = func() time.Time { return now }
	hosts, err := c.Hosts(context.Background())
	if err != nil || len(hosts) != 1 || !hosts[0].LastSeen.Equal(now) || !hosts[0].Online {
		t.Fatalf("%v %+v", err, hosts)
	}
}

// TestHostsQueryInVictoriaMetrics runs HostsQuery in a real VictoriaMetrics (opt-in: IRONWATCH_TEST_VM_URL,
// e.g. http://localhost:8428, started with -search.latencyOffset=0s).
func TestHostsQueryInVictoriaMetrics(t *testing.T) {
	base := strings.TrimRight(os.Getenv("IRONWATCH_TEST_VM_URL"), "/")
	if base == "" {
		t.Skip("IRONWATCH_TEST_VM_URL not set")
	}
	tenant := fmt.Sprintf("t%d", time.Now().UnixNano())
	now := time.Now().Truncate(time.Second)
	imp := func(ago time.Duration, host, lines string) {
		t.Helper()
		q := url.Values{"timestamp": {strconv.FormatInt(now.Add(-ago).UnixMilli(), 10)},
			"extra_label": {"tenant=" + tenant, "site=hq", "host=" + host, "os=linux"}}
		resp, err := http.Post(base+"/api/v1/import/prometheus?"+q.Encode(), "text/plain", strings.NewReader(lines))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode/100 != 2 {
			t.Fatalf("import: %s", resp.Status)
		}
	}
	imp(30*time.Second, "agent", "up{job=\"node\"} 1\n")
	imp(10*time.Minute, "agent-gone", "up{job=\"node\"} 1\n")
	// polled every 5 minutes: seen until 4 minutes after each poll; last poll 3 minutes ago (seen until 1 minute
	// from now) and 11 minutes ago
	poll := "up{job=\"extension\"} 1\nironwatch_extension_interval_seconds{job=\"extension\"} 300\n"
	imp(3*time.Minute, "snipe-it", poll)
	imp(11*time.Minute, "mantis", poll)
	// polled every 30 seconds: no extra time
	imp(2*time.Minute, "fast", "up{job=\"extension\"} 1\nironwatch_extension_interval_seconds{job=\"extension\"} 30\n")
	if resp, err := http.Get(base + "/internal/force_flush"); err == nil {
		resp.Body.Close()
	}
	resp, err := http.Get(base + "/api/v1/query?" + url.Values{"query": {HostsQuery}, "time": {strconv.FormatInt(now.Unix(), 10)},
		"extra_filters[]": {`{tenant="` + tenant + `"}`}}.Encode())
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
		t.Fatalf("%v %s", err, body.Error)
	}
	got := map[string]int64{}
	for _, r := range body.Data.Result {
		v, _ := strconv.ParseFloat(r.Value[1].(string), 64)
		got[r.Metric["host"]] = int64(v) - now.Unix()
		if r.Metric["os"] != "linux" || r.Metric["site"] != "hq" {
			t.Errorf("labels lost: %v", r.Metric)
		}
	}
	want := map[string]int64{"agent": -30, "agent-gone": -600, "snipe-it": 60, "mantis": -420, "fast": -120}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("seconds relative to now: got %v, want %v", got, want)
	}
}

func TestHostsUpstreamError(t *testing.T) {
	vm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer vm.Close()
	if _, err := New(config.Config{VictoriaMetricsURL: vm.URL}).Hosts(context.Background()); err == nil {
		t.Fatal("expected error")
	}
}

func TestLogsMessageFallback(t *testing.T) {
	vl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, `{"_msg":"plain line"}`)
		fmt.Fprintln(w, `{"_msg":"missing _msg field; see https://docs.victoriametrics.com/victorialogs/keyconcepts/#message-field","msg":"caddy style"}`)
		fmt.Fprintln(w, `{"_msg":"missing _msg field; see https://docs.victoriametrics.com/victorialogs/keyconcepts/#message-field","message":"windows style"}`)
		fmt.Fprintln(w, `{"_msg":"missing _msg field; see https://docs.victoriametrics.com/victorialogs/keyconcepts/#message-field","foo":"bar"}`)
	}))
	defer vl.Close()

	c := New(config.Config{VictoriaLogsURL: vl.URL})
	got, err := c.Logs(context.Background(), "*", time.Now().Add(-time.Hour), time.Now(), 10)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"plain line", "caddy style", "windows style", "missing _msg field"}
	for i, w := range want {
		if i >= len(got) || len(got[i]["_msg"]) < len(w) || got[i]["_msg"][:len(w)] != w {
			t.Fatalf("entry %d: %+v", i, got)
		}
	}
}

func TestAuthTransport(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, _ := r.BasicAuth()
		got = append(got, u+":"+p)
		if r.URL.Path == "/health" {
			_, _ = w.Write([]byte("OK"))
		}
	}))
	defer srv.Close()
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, _ := r.BasicAuth()
		got = append(got, "other "+u+":"+p)
	}))
	defer other.Close()

	c := New(config.Config{VictoriaMetricsURL: srv.URL, VictoriaMetricsPassword: "vm-pw", VictoriaLogsURL: srv.URL + "/", VictoriaLogsPassword: "vm-pw"})
	if err := c.expectOK(context.Background(), srv.URL+"/health"); err != nil {
		t.Fatal(err)
	}
	_ = c.expectOK(context.Background(), other.URL+"/health")
	if len(got) != 2 || got[0] != "ironwatch:vm-pw" || got[1] != "other :" {
		t.Fatalf("%v", got)
	}
	if h := BasicAuthHeader("ironwatch", "pw"); h != "Basic aXJvbndhdGNoOnB3" {
		t.Fatal(h)
	}
	if BasicAuthHeader("ironwatch", "") != "" {
		t.Fatal("no password, no header")
	}
}
