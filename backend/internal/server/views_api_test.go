// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"ironwatch/internal/alerting"
	"ironwatch/internal/store"
	"ironwatch/internal/upstream"
)

// fakeData records the filters it was queried with and returns canned data.
type fakeData struct {
	mu      sync.Mutex
	filters []string // metric extra_filters and log queries
}

func (f *fakeData) record(s string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.filters = append(f.filters, s)
}

func (f *fakeData) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.filters
	f.filters = nil
	return out
}

func (f *fakeData) QueryFiltered(_ context.Context, q, filter string) ([]upstream.Sample, error) {
	f.record(filter)
	switch q { // services (one per state series)
	case "node_systemd_unit_state == 1":
		return []upstream.Sample{
			{Labels: map[string]string{"tenant": "acme", "host": "web1", "name": "nginx.service", "state": "active"}, Value: 1},
			{Labels: map[string]string{"tenant": "acme", "host": "web1", "name": "networking.service", "state": "failed"}, Value: 1},
			{Labels: map[string]string{"tenant": "acme", "host": "web1", "name": "apt-daily.service", "state": "inactive"}, Value: 1},
			{Labels: map[string]string{"tenant": "other", "host": "db1", "name": "postgresql.service", "state": "failed"}, Value: 1},
		}, nil
	case "windows_service_state == 1":
		return []upstream.Sample{
			{Labels: map[string]string{"tenant": "acme", "host": "win1", "name": "w3svc", "state": "stopped"}, Value: 1},
			{Labels: map[string]string{"tenant": "acme", "host": "win1", "name": "spooler", "state": "stopped"}, Value: 1},
		}, nil
	case "windows_service_start_mode == 1":
		return []upstream.Sample{
			{Labels: map[string]string{"tenant": "acme", "host": "win1", "name": "w3svc", "start_mode": "auto"}, Value: 1},
			{Labels: map[string]string{"tenant": "acme", "host": "win1", "name": "spooler", "start_mode": "manual"}, Value: 1},
		}, nil
	case `avg_over_time(windows_service_state{state="running"}[7d])`: // w3svc normally runs, the updater does not
		return []upstream.Sample{
			{Labels: map[string]string{"tenant": "acme", "host": "win1", "name": "w3svc"}, Value: 0.99},
		}, nil
	case "max by (instance) (apache_up)":
		return []upstream.Sample{{Labels: map[string]string{"instance": "apache"}, Value: 1}}, nil
	case "max by (instance) (apache_uptime_seconds_total)":
		return []upstream.Sample{{Labels: map[string]string{"instance": "apache"}, Value: 3600}}, nil
	case "apache_info":
		return []upstream.Sample{{Labels: map[string]string{"instance": "apache", "version": "Apache/2.4.71 (Debian)", "mpm": "event"}, Value: 1}}, nil
	case "windows_service_info":
		return []upstream.Sample{{Labels: map[string]string{"tenant": "acme", "host": "win1", "name": "w3svc", "display_name": "World Wide Web Publishing Service"}, Value: 1}}, nil
	}
	// a reverse proxy module (HAProxy "edge") next to Apache
	edge := func(v float64, extra ...string) upstream.Sample {
		l := map[string]string{"instance": "edge", "webserver": "haproxy"}
		for i := 0; i+1 < len(extra); i += 2 {
			l[extra[i]] = extra[i+1]
		}
		return upstream.Sample{Labels: l, Value: v}
	}
	switch {
	case q == `max by (instance, webserver) (up{webserver=~"`+alerting.ProxyTypes+`"})`:
		return []upstream.Sample{edge(1)}, nil
	case strings.HasPrefix(q, "max by (instance, webserver) (haproxy_process_start_time_seconds"):
		return []upstream.Sample{edge(float64(time.Now().Unix() - 7200))}, nil
	case q == "max by (instance, version) (haproxy_process_build_info)":
		return []upstream.Sample{edge(1, "version", "3.2.25")}, nil
	case q == alerting.ProxyServers:
		return []upstream.Sample{edge(1, "proxy", "app", "server", "app1", "state", "UP"), edge(1, "proxy", "app", "server", "app2", "state", "DOWN")}, nil
	case strings.HasPrefix(q, `sum(sum by (instance) (increase(haproxy_frontend_http_responses_total{code="5xx"}`):
		return []upstream.Sample{{Labels: map[string]string{}, Value: 31}}, nil
	case strings.HasPrefix(q, "sum(sum by (instance) (increase(haproxy_frontend_http_responses_total["):
		return []upstream.Sample{{Labels: map[string]string{}, Value: 62}}, nil
	case strings.HasPrefix(q, "sum(sum by (instance) (haproxy_frontend_current_sessions)"):
		return []upstream.Sample{{Labels: map[string]string{}, Value: 3}}, nil
	}
	if strings.Contains(q, "node_cpu_seconds_total") && !strings.HasPrefix(q, "count") {
		return []upstream.Sample{
			{Labels: map[string]string{"tenant": "acme", "host": "web1"}, Value: 20},
			{Labels: map[string]string{"tenant": "acme", "host": "web2"}, Value: 60},
		}, nil
	}
	return nil, nil
}

func (f *fakeData) QueryRange(_ context.Context, _ string, start, _ time.Time, _ time.Duration, filter string) ([]upstream.Series, error) {
	f.record(filter)
	return []upstream.Series{{Labels: map[string]string{"mount": "/"}, Times: []int64{start.Unix()}, Values: []float64{42}}}, nil
}

func (f *fakeData) Logs(_ context.Context, q string, _, _ time.Time, _ int) ([]upstream.LogEntry, error) {
	f.record(q)
	if strings.Contains(q, "webserver:in(") { // access statistics
		switch {
		case strings.Contains(q, "| stats count() requests"):
			return []upstream.LogEntry{{"requests": "120", "bytes": "204800", "clients": "7", "e5": "5", "e4": "15"}}, nil
		case strings.Contains(q, "| stats by (status)"):
			return []upstream.LogEntry{{"status": "200", "hits": "100"}, {"status": "404", "hits": "15"}, {"status": "503", "hits": "5"}}, nil
		case strings.Contains(q, "| stats by (path)"):
			return []upstream.LogEntry{{"path": "/", "hits": "60", "bytes": "1000"}}, nil
		case strings.Contains(q, "| stats by (_time:"):
			return nil, nil
		}
	}
	if strings.Contains(q, "row_max(_time, host, _msg) sample") { // unknown syslog senders (ignores the tenant filter on purpose)
		return unknownSenderRows, nil
	}
	if strings.Contains(q, "| stats by (tenant, host) count() hits") { // log rules
		return []upstream.LogEntry{{"tenant": "acme", "host": "web1", "hits": "4"}, {"tenant": "acme", "host": "web2", "hits": "1"}}, nil
	}
	return []upstream.LogEntry{{"_msg": "hello", "host": "web1", "level": "err"}}, nil
}

func (f *fakeData) LogHits(_ context.Context, q string, start, _ time.Time, _ time.Duration, _ string) ([]upstream.HitsSeries, error) {
	f.record(q)
	return []upstream.HitsSeries{{Fields: map[string]string{"level": "err"}, Timestamps: []time.Time{start}, Values: []int64{3}}}, nil
}

func (f *fakeData) LogFieldValues(_ context.Context, q, field string, _, _ time.Time, _ int) ([]upstream.FieldValue, error) {
	f.record(q)
	if field == "tenant" {
		return []upstream.FieldValue{{Value: "acme", Hits: 5}, {Value: "other", Hits: 7}}, nil
	}
	return []upstream.FieldValue{{Value: "err", Hits: 2}, {Value: "warning", Hits: 1}}, nil
}

func TestTenantScopedViews(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a := e.adminClient()
	a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "acme", "name": "Acme"}, 201)
	a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "other", "name": "Other"}, 201)
	for _, h := range []store.HostRecord{
		{Tenant: "acme", Host: "web1", OS: "linux"}, {Tenant: "other", Host: "db1", OS: "windows"}, {Tenant: "acme", Host: "sw1", OS: "network"},
	} {
		h.LastSeen = time.Now()
		if err := e.st.UpsertHost(ctx, h); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	for _, tenant := range []string{"acme", "other", "platform"} {
		if _, err := e.st.InsertAlert(ctx, store.Alert{Fingerprint: tenant, RuleKind: "cpu_high", Severity: "critical", Status: "firing",
			Tenant: tenant, Host: "x", StartedAt: now, FiringAt: &now}); err != nil {
			t.Fatal(err)
		}
	}

	a.expect("POST", "/api/v1/users", map[string]any{"username": "cust", "role": "operator", "tenants": []string{"nope"}}, 422)
	ur := a.expect("POST", "/api/v1/users", map[string]any{"username": "cust", "role": "operator", "tenants": []string{"acme"}}, 201)
	if ts := ur.body["user"].(map[string]any)["tenants"].([]any); len(ts) != 1 || ts[0] != "acme" {
		t.Fatalf("%s", ur.raw)
	}
	c := e.client()
	tmp := ur.body["temporaryPassword"].(string)
	c.expect("POST", "/api/v1/auth/login", map[string]string{"username": "cust", "password": tmp}, 200)
	c.expect("POST", "/api/v1/auth/password", map[string]string{"currentPassword": tmp, "newPassword": "customer-password"}, 200)

	// registry and alerts are filtered
	hr := c.expect("GET", "/api/v1/hosts", nil, 200)
	if hosts := hr.body["hosts"].([]any); len(hosts) != 2 || strings.Contains(string(hr.raw), "db1") {
		t.Fatalf("hosts: %s", hr.raw)
	}
	ar := c.expect("GET", "/api/v1/alerts", nil, 200)
	open := ar.body["open"].([]any)
	if len(open) != 1 || open[0].(map[string]any)["tenant"] != "acme" {
		t.Fatalf("alerts: %s", ar.raw)
	}
	all, _ := e.st.OpenAlerts(ctx)
	for _, al := range all {
		want := 404
		if al.Tenant == "acme" {
			want = 200
		}
		c.expect("POST", "/api/v1/alerts/"+itoa(al.ID)+"/ack", nil, want)
	}

	// every engine query carries the tenant restriction
	e.data.seen()
	or := c.expect("GET", "/api/v1/overview?range=6h", nil, 200)
	for _, f := range e.data.seen() {
		if !strings.Contains(f, `"^(acme)$"`) && !strings.HasPrefix(f, `tenant:in("acme")`) {
			t.Errorf("unscoped overview query: %q", f)
		}
	}
	counts := or.body["counts"].(map[string]any)
	if counts["systems"] != 1.0 || counts["devices"] != 1.0 || counts["alerts"].(map[string]any)["critical"] != 1.0 || counts["logErrors"] != 3.0 || counts["alertsFired"] != 1.0 {
		t.Fatalf("counts: %v", counts)
	}
	if cpu := or.body["now"].(map[string]any)["cpu"].(map[string]any); cpu["median"] != 40.0 || cpu["max"] != 60.0 {
		t.Fatalf("cpu stats: %v", cpu)
	}
	if n := len(or.body["times"].([]any)); n != 241 {
		t.Fatalf("grid points: %d", n)
	}

	lr := c.expect("GET", "/api/v1/logs/search?q=hello&tenant=other&level=error", nil, 200)
	if q := lr.body["query"].(string); !strings.HasPrefix(q, `tenant:in("acme") tenant:in("other")`) {
		t.Fatalf("log query: %s", q)
	}
	fr := c.expect("GET", "/api/v1/logs/facets", nil, 200)
	facets := fr.body["facets"].(map[string]any)
	if ten := facets["tenant"].([]any); len(ten) != 1 {
		t.Fatalf("foreign tenant in facets: %s", fr.raw)
	}
	if lv := facets["level"].([]any); len(lv) != 2 || lv[0].(map[string]any)["value"] != "error" {
		t.Fatalf("level classes: %s", fr.raw)
	}
	c.expect("GET", "/api/v1/logs/context?stream_id=xyz&time=2026-01-01T00:00:00Z", nil, 400)

	// host detail: own host only
	hosts, _ := e.st.ListHosts(ctx)
	for _, h := range hosts {
		want := 404
		if h.Tenant == "acme" {
			want = 200
		}
		c.expect("GET", "/api/v1/hosts/"+itoa(h.ID)+"/detail?range=1h", nil, want)
	}
	c.expect("GET", "/api/v1/checks/status", nil, 200)

	// saved searches are per user
	sr := c.expect("POST", "/api/v1/logs/saved", map[string]any{"name": "Errors", "params": map[string]any{"q": "x"}}, 200)
	c.expect("POST", "/api/v1/logs/saved", map[string]any{"name": "Bad", "params": []int{1}}, 422)
	if l := a.expect("GET", "/api/v1/logs/saved", nil, 200); len(l.body["searches"].([]any)) != 0 {
		t.Fatal("saved searches leaked to another user")
	}
	sid := itoa(int64(sr.body["id"].(float64)))
	a.expect("DELETE", "/api/v1/logs/saved/"+sid, nil, 404)
	c.expect("DELETE", "/api/v1/logs/saved/"+sid, nil, 204)

	// lifting the restriction (null) shows everything again
	uid := itoa(int64(ur.body["user"].(map[string]any)["id"].(float64)))
	a.expect("PATCH", "/api/v1/users/"+uid, map[string]any{"tenants": nil}, 200)
	if hr := c.expect("GET", "/api/v1/hosts", nil, 200); len(hr.body["hosts"].([]any)) != 3 {
		t.Fatalf("%s", hr.raw)
	}
}
