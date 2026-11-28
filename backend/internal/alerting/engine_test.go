// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package alerting

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"ironwatch/internal/notify"
	"ironwatch/internal/store"
	"ironwatch/internal/testdb"
	"ironwatch/internal/upstream"
	"ironwatch/internal/vault"
)

type fakeSource struct {
	mu       sync.Mutex
	hosts    []upstream.Host
	cpu      []upstream.Sample
	results  map[string][]upstream.Sample // further queries
	queryErr error
	status   []upstream.ComponentStatus
}

func (f *fakeSource) Query(_ context.Context, q string) ([]upstream.Sample, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.queryErr != nil {
		return nil, f.queryErr
	}
	if q == CPUQuery {
		return f.cpu, nil
	}
	return f.results[q], nil
}

func (f *fakeSource) Hosts(context.Context) ([]upstream.Host, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hosts, nil
}

func (f *fakeSource) Status(context.Context) []upstream.ComponentStatus { return f.status }

type inbox struct {
	mu   sync.Mutex
	msgs []notify.Message
}

func (in *inbox) take() []notify.Message {
	in.mu.Lock()
	defer in.mu.Unlock()
	m := in.msgs
	in.msgs = nil
	return m
}

type fixture struct {
	t      *testing.T
	st     *store.Store
	src    *fakeSource
	engine *Engine
	now    time.Time
	all    *inbox // channel for all tenants, min severity info
	acme   *inbox // channel for tenant "acme" only, critical only
}

const testKey = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

func webhook(t *testing.T, in *inbox) string {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m notify.Message
		_ = json.NewDecoder(r.Body).Decode(&m)
		in.mu.Lock()
		in.msgs = append(in.msgs, m)
		in.mu.Unlock()
	}))
	t.Cleanup(ts.Close)
	return ts.URL
}

func newFixture(t *testing.T) *fixture {
	st := testdb.New(t)
	ctx := context.Background()
	v, _ := vault.New(testKey)
	f := &fixture{t: t, st: st, src: &fakeSource{}, now: time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC), all: &inbox{}, acme: &inbox{}}

	acme, err := st.CreateTenant(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []store.ChannelInput{
		{Name: "all", Type: notify.TypeWebhook, Config: raw(notify.WebhookConfig{URL: webhook(t, f.all)}), Enabled: true, MinSeverity: "info", Locale: "de", SendResolved: true},
		{Name: "acme", Type: notify.TypeWebhook, Config: raw(notify.WebhookConfig{URL: webhook(t, f.acme)}), Enabled: true, MinSeverity: "critical", Locale: "en", TenantID: &acme.ID, SendResolved: false},
		{Name: "off", Type: notify.TypeWebhook, Config: raw(notify.WebhookConfig{URL: "http://127.0.0.1:1"}), Enabled: false, MinSeverity: "info", Locale: "de"},
	} {
		if _, err := st.CreateChannel(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	n := NewNotifier(st, v, notify.Options{}, log)
	n.now = func() time.Time { return f.now }
	f.engine = NewEngine(st, f.src, n, log)
	f.engine.now = func() time.Time { return f.now }
	return f
}

func raw(v any) json.RawMessage { b, _ := json.Marshal(v); return b }

func (f *fixture) eval() {
	f.t.Helper()
	if err := f.engine.Evaluate(context.Background()); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) open() []store.Alert {
	a, err := f.st.OpenAlerts(context.Background())
	if err != nil {
		f.t.Fatal(err)
	}
	return a
}

func TestHostDownFiresImmediatelyAndResolves(t *testing.T) {
	f := newFixture(t)
	f.src.hosts = []upstream.Host{
		{Tenant: "acme", Site: "hq", Host: "srv-a", OS: "linux", LastSeen: f.now.Add(-10 * time.Minute)},
		{Tenant: "acme", Site: "hq", Host: "srv-b", OS: "linux", LastSeen: f.now.Add(-time.Minute)},
	}
	f.eval()

	open := f.open()
	if len(open) != 1 || open[0].Host != "srv-a" || open[0].Status != "firing" {
		t.Fatalf("%+v", open)
	}
	all := f.all.take()
	if len(all) != 1 || !strings.HasPrefix(all[0].Title, "[KRITISCH] srv-a ist nicht erreichbar") || !strings.Contains(all[0].Body, "Mandant: acme") {
		t.Fatalf("%+v", all)
	}
	acme := f.acme.take()
	if len(acme) != 1 || acme[0].Title != "[CRITICAL] srv-a is unreachable" {
		t.Fatalf("tenant channel (en): %+v", acme)
	}

	// still down: no new notification
	f.now = f.now.Add(time.Minute)
	f.eval()
	if m := f.all.take(); len(m) != 0 {
		t.Fatalf("duplicate notification: %+v", m)
	}

	// host reports again → resolved; the tenant channel does not want resolved messages
	f.src.hosts[0].LastSeen = f.now
	f.now = f.now.Add(30 * time.Second)
	f.eval()
	if len(f.open()) != 0 {
		t.Fatal("alert must be resolved")
	}
	res := f.all.take()
	if len(res) != 1 || res[0].Status != notify.StatusResolved || !strings.HasPrefix(res[0].Title, "[BEHOBEN]") {
		t.Fatalf("%+v", res)
	}
	if m := f.acme.take(); len(m) != 0 {
		t.Fatalf("send_resolved=false ignored: %+v", m)
	}
}

func TestHostDownSurvivesLookbackWindow(t *testing.T) {
	f := newFixture(t)
	f.src.hosts = []upstream.Host{{Tenant: "acme", Host: "srv-a", LastSeen: f.now.Add(-10 * time.Minute)}}
	f.eval()
	// after 24h the host drops out of the metrics query, but the registry keeps it down
	f.src.hosts = nil
	f.now = f.now.Add(48 * time.Hour)
	f.eval()
	if open := f.open(); len(open) != 1 || open[0].Status != "firing" {
		t.Fatalf("%+v", open)
	}
	// removing the host from the registry resolves the alert
	hosts, _ := f.st.ListHosts(context.Background())
	if _, err := f.st.DeleteHost(context.Background(), hosts[0].ID); err != nil {
		t.Fatal(err)
	}
	f.eval()
	if len(f.open()) != 0 {
		t.Fatal("deleted host must not alert")
	}
}

// A system removed while its last data is still within the 24h window of the host query must not come
// back (and alert again) until it sends new data.
func TestRemovedHostStaysRemoved(t *testing.T) {
	f := newFixture(t)
	f.src.hosts = []upstream.Host{{Tenant: "acme", Host: "srv-old", LastSeen: time.Now().Add(-10 * time.Minute)}}
	f.eval()
	hosts, _ := f.st.ListHosts(context.Background())
	if len(hosts) != 1 {
		t.Fatalf("%+v", hosts)
	}
	if _, err := f.st.DeleteHost(context.Background(), hosts[0].ID); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(10 * time.Minute)
	f.eval()
	if hosts, _ := f.st.ListHosts(context.Background()); len(hosts) != 0 {
		t.Fatalf("removed host is back: %+v", hosts)
	}
	if open := f.open(); len(open) != 0 {
		t.Fatalf("removed host alerts: %+v", open)
	}
	// it sends data again: back in the registry
	f.src.hosts[0].LastSeen = time.Now().Add(time.Minute)
	f.eval()
	if hosts, _ := f.st.ListHosts(context.Background()); len(hosts) != 1 {
		t.Fatalf("host with new data must come back: %+v", hosts)
	}
}

func TestPendingForDurationAndQueryErrors(t *testing.T) {
	f := newFixture(t)
	cpu := func(v float64) []upstream.Sample {
		return []upstream.Sample{{Labels: map[string]string{"tenant": "acme", "site": "hq", "host": "srv-c"}, Value: v}}
	}
	f.src.cpu = cpu(97)
	f.eval()
	open := f.open()
	if len(open) != 1 || open[0].Status != "pending" || open[0].RuleKind != KindCPUHigh {
		t.Fatalf("%+v", open)
	}
	if m := f.all.take(); len(m) != 0 {
		t.Fatal("pending alerts must not notify")
	}

	// a failing query keeps the state instead of resolving
	f.src.queryErr = errors.New("vm down")
	f.now = f.now.Add(5 * time.Minute)
	f.eval()
	if len(f.open()) != 1 {
		t.Fatal("query error must not clear alerts")
	}
	f.src.queryErr = nil

	// after the configured 10 minutes it fires (warning: not for the critical-only tenant channel)
	f.now = f.now.Add(6 * time.Minute)
	f.eval()
	if open := f.open(); open[0].Status != "firing" {
		t.Fatalf("%+v", open)
	}
	m := f.all.take()
	if len(m) != 1 || m[0].Title != "[WARNUNG] srv-c: CPU-Auslastung 97 %" || !strings.Contains(m[0].Body, "Schwelle: 90 %") {
		t.Fatalf("%+v", m)
	}
	if m := f.acme.take(); len(m) != 0 {
		t.Fatal("min severity ignored")
	}

	// pending alert that recovers before firing disappears silently
	f.src.cpu = append(cpu(20), upstream.Sample{Labels: map[string]string{"tenant": "acme", "host": "srv-d"}, Value: 99})
	f.eval()
	f.all.take()
	f.src.cpu = cpu(20)
	f.now = f.now.Add(time.Minute)
	f.eval()
	if len(f.open()) != 0 {
		t.Fatalf("%+v", f.open())
	}
	resolved, _ := f.st.ResolvedAlerts(context.Background(), 10)
	if len(resolved) != 1 || resolved[0].Host != "srv-c" {
		t.Fatalf("pending alert must be deleted, not resolved: %+v", resolved)
	}
}

func TestRepeatAndAck(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if err := f.st.PutSetting(ctx, SettingsKey, Settings{RepeatMinutes: 60, Timezone: "Europe/Berlin"}, nil); err != nil {
		t.Fatal(err)
	}
	f.src.hosts = []upstream.Host{{Tenant: "acme", Host: "srv-a", LastSeen: f.now.Add(-10 * time.Minute)}}
	f.eval()
	f.all.take()

	f.now = f.now.Add(30 * time.Minute)
	f.eval()
	if len(f.all.take()) != 0 {
		t.Fatal("repeated too early")
	}
	f.now = f.now.Add(31 * time.Minute)
	f.eval()
	if m := f.all.take(); len(m) != 1 {
		t.Fatalf("expected repeat, got %d", len(m))
	}

	user, _ := f.st.CreateUser(ctx, store.NewUser{Username: "op", PasswordHash: "x", Role: store.RoleOperator})
	if err := f.st.AckAlert(ctx, f.open()[0].ID, user.ID); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(2 * time.Hour)
	f.eval()
	if len(f.all.take()) != 0 {
		t.Fatal("acknowledged alerts must not repeat")
	}
}

func TestDisabledRuleAndPlatformComponent(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.src.status = []upstream.ComponentStatus{{ID: "victorialogs", State: upstream.StateDown}}
	f.eval()
	if open := f.open(); len(open) != 1 || open[0].Status != "pending" || open[0].Tenant != PlatformTenant {
		t.Fatalf("%+v", open)
	}
	f.now = f.now.Add(3 * time.Minute)
	f.eval()
	m := f.all.take()
	if len(m) != 1 || m[0].Title != "[KRITISCH] Plattform-Komponente Logs gestört" {
		t.Fatalf("%+v", m)
	}
	if len(f.acme.take()) != 0 {
		t.Fatal("platform alerts must not go to tenant channels")
	}

	// disabling the rule resolves its alerts
	rules, _ := f.st.ListRules(ctx)
	for _, r := range rules {
		if r.Kind == KindPlatformComponent {
			r.Enabled = false
			if err := f.st.UpdateRule(ctx, r); err != nil {
				t.Fatal(err)
			}
		}
	}
	f.eval()
	if len(f.open()) != 0 {
		t.Fatal("disabled rule must clear its alerts")
	}
}

func TestDeliveryErrorsAreRecorded(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.st.CreateChannel(ctx, store.ChannelInput{
		Name: "broken", Type: notify.TypeWebhook, Config: raw(notify.WebhookConfig{URL: "http://127.0.0.1:1/x"}),
		Enabled: true, MinSeverity: "info", Locale: "de",
	}); err != nil {
		t.Fatal(err)
	}
	f.src.hosts = []upstream.Host{{Tenant: "acme", Host: "srv-a", LastSeen: f.now.Add(-time.Hour)}}
	f.eval()
	chs, _ := f.st.ListChannels(ctx)
	for _, c := range chs {
		switch c.Name {
		case "broken":
			if c.LastError == nil || c.LastSuccessAt != nil {
				t.Fatalf("%+v", c)
			}
		case "all":
			if c.LastSuccessAt == nil || c.LastError != nil {
				t.Fatalf("%+v", c)
			}
		}
	}
}

func TestChecksCertsDevicesDatabases(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	// fire immediately to keep the test short
	rules, _ := f.st.ListRules(ctx)
	for _, r := range rules {
		r.ForSeconds = 0
		if err := f.st.UpdateRule(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	lbl := func(kv ...string) map[string]string {
		m := map[string]string{}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	f.src.results = map[string][]upstream.Sample{
		checkQuery: {
			{Labels: lbl("tenant", "acme", "check", "website", "target", "https://x"), Value: 0},
			{Labels: lbl("tenant", "acme", "check", "intranet", "target", "https://y"), Value: 1},
		},
		certQuery: {
			{Labels: lbl("tenant", "acme", "check", "website"), Value: 9.6},
			{Labels: lbl("tenant", "acme", "check", "intranet"), Value: 80},
		},
		deviceQuery: {
			{Labels: lbl("tenant", "acme", "site", "hq", "host", "sw-core"), Value: 0},
			{Labels: lbl("tenant", "acme", "site", "hq", "host", "fw-01"), Value: 1},
		},
		databaseQuery: {
			{Labels: lbl("tenant", "acme", "host", "srv-db", "instance", "erp-db"), Value: 0},
		},
		redisMemoryQuery: {
			{Labels: lbl("tenant", "acme", "host", "srv-cache", "instance", "cache"), Value: 95.2},
			{Labels: lbl("tenant", "acme", "host", "srv-cache", "instance", "sessions"), Value: 40},
		},
		redisPersistenceQuery: {
			{Labels: lbl("tenant", "acme", "host", "srv-cache", "instance", "cache"), Value: 0},
			{Labels: lbl("tenant", "acme", "host", "srv-cache", "instance", "sessions"), Value: 1},
		},
	}
	f.eval()
	titles := map[string]string{}
	for _, m := range f.all.take() {
		titles[m.Title] = m.Body
	}
	for _, want := range []string{
		"[KRITISCH] Prüfung „website“ fehlgeschlagen",
		"[WARNUNG] Zertifikat von „website“ läuft in 10 Tagen ab",
		"[KRITISCH] Gerät sw-core antwortet nicht",
		"[KRITISCH] srv-db: Datenbank erp-db nicht erreichbar",
		// both Redis alerts of srv-cache are one incident, titled after the more severe one
		"[KRITISCH] srv-cache: Redis cache kann nicht auf die Platte schreiben (RDB/AOF) (+1 weitere)",
	} {
		if _, ok := titles[want]; !ok {
			t.Errorf("missing %q in %v", want, titles)
		}
	}
	if b := titles["[KRITISCH] srv-cache: Redis cache kann nicht auf die Platte schreiben (RDB/AOF) (+1 weitere)"]; !strings.Contains(b, "- [WARNUNG] srv-cache: Redis cache nutzt 95 % von maxmemory") {
		t.Errorf("incident lists both alerts: %q", b)
	}
	if len(f.open()) != 6 {
		t.Fatalf("expected exactly 6 alerts, got %+v", f.open())
	}
}

func TestMaintenanceSilencesAndReportsAfterwards(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.st.CreateMaintenance(ctx, store.MaintenanceWindow{Tenant: "acme", Site: "hq", StartsAt: f.now.Add(-time.Minute), EndsAt: f.now.Add(30 * time.Minute), Reason: "patch day"}, nil); err != nil {
		t.Fatal(err)
	}
	f.src.hosts = []upstream.Host{
		{Tenant: "acme", Site: "hq", Host: "srv-a", LastSeen: f.now.Add(-10 * time.Minute)},  // in maintenance
		{Tenant: "acme", Site: "hq", Host: "srv-b", LastSeen: f.now.Add(-10 * time.Minute)},  // in maintenance, recovers during it
		{Tenant: "acme", Site: "lab", Host: "srv-c", LastSeen: f.now.Add(-10 * time.Minute)}, // other site
	}
	f.eval()
	if open := f.open(); len(open) != 3 {
		t.Fatalf("alerts must be recorded during maintenance: %+v", open)
	}
	all := f.all.take()
	if len(all) != 1 || !strings.Contains(all[0].Title, "srv-c") {
		t.Fatalf("only the system outside the window may be notified: %+v", all)
	}
	f.acme.take()

	// srv-b recovers during the window: no "resolved" message for a silenced alert
	f.src.hosts[1].LastSeen = f.now
	f.now = f.now.Add(30 * time.Second)
	f.eval()
	if m := f.all.take(); len(m) != 0 {
		t.Fatalf("resolved message for a silenced alert: %+v", m)
	}

	// the window ends while srv-a is still down → reported now, exactly once
	f.src.hosts[1].LastSeen = f.now.Add(31 * time.Minute)
	f.now = f.now.Add(31 * time.Minute)
	f.eval()
	all = f.all.take()
	if len(all) != 1 || !strings.Contains(all[0].Title, "srv-a") || all[0].Status != notify.StatusFiring {
		t.Fatalf("after maintenance: %+v", all)
	}
	f.now = f.now.Add(time.Minute)
	f.eval()
	if m := f.all.take(); len(m) != 0 {
		t.Fatalf("reported twice: %+v", m)
	}
}

func TestMaintenanceScope(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	w := func(tenant, site, host string) []store.MaintenanceWindow {
		return []store.MaintenanceWindow{{Tenant: tenant, Site: site, Host: host, StartsAt: now, EndsAt: now.Add(time.Hour)}}
	}
	cases := []struct {
		win  []store.MaintenanceWindow
		at   time.Time
		want bool
	}{
		{w("", "", ""), now, true},
		{w("acme", "", ""), now, true},
		{w("other", "", ""), now, false},
		{w("acme", "hq", ""), now, true},
		{w("acme", "lab", ""), now, false},
		{w("acme", "", "srv-a"), now, true},
		{w("acme", "", "srv-b"), now, false},
		{w("acme", "", ""), now.Add(-time.Second), false},
		{w("acme", "", ""), now.Add(time.Hour), false},
	}
	for i, c := range cases {
		if got := store.InMaintenance(c.win, "acme", "hq", "srv-a", c.at); got != c.want {
			t.Errorf("case %d: got %v", i, got)
		}
	}
}
