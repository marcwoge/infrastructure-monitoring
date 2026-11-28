// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package alerting

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"ironwatch/internal/notify"
	"ironwatch/internal/store"
	"ironwatch/internal/upstream"
)

func TestPickIncident(t *testing.T) {
	t0 := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	window := 5 * time.Minute
	hostInc := &store.Incident{ID: 1, Tenant: "acme", Site: "hq", Host: "srv-a", LastAlertAt: t0}
	otherSite := &store.Incident{ID: 2, Tenant: "acme", Site: "branch", Host: "srv-x", LastAlertAt: t0}
	foreign := &store.Incident{ID: 3, Tenant: "other", Site: "hq", Host: "srv-z", LastAlertAt: t0}
	incidents := []*store.Incident{hostInc, otherSite, foreign}
	byHost := map[SystemKey]int64{keyOf("acme", "srv-a"): 1, keyOf("acme", "srv-x"): 2, keyOf("other", "srv-z"): 3}
	cause := "acme/srv-x"

	for _, c := range []struct {
		name string
		a    store.Alert
		at   time.Time
		want int64 // 0 = a new incident
	}{
		{"same system within the window", store.Alert{Tenant: "acme", Site: "hq", Host: "SRV-A"}, t0.Add(4 * time.Minute), 1},
		{"same system after the window", store.Alert{Tenant: "acme", Site: "hq", Host: "srv-a"}, t0.Add(6 * time.Minute), 0},
		{"same site within the window", store.Alert{Tenant: "acme", Site: "hq", Host: "srv-b"}, t0.Add(time.Minute), 1},
		{"same site after the window", store.Alert{Tenant: "acme", Site: "hq", Host: "srv-b"}, t0.Add(10 * time.Minute), 0},
		{"no site, other system", store.Alert{Tenant: "acme", Host: "srv-c"}, t0, 0},
		{"other tenant at a site of the same name", store.Alert{Tenant: "acme", Site: "hq", Host: "srv-z"}, t0.Add(time.Hour), 0},
		{"follow-on fault joins its cause, also later", store.Alert{Tenant: "acme", Site: "hq", Host: "vm-1", CausedBy: &cause}, t0.Add(time.Hour), 2},
	} {
		got, ok := pickIncident(c.a, c.at, incidents, byHost, window)
		if !ok {
			got = 0
		}
		if got != c.want {
			t.Errorf("%s: incident %d, want %d", c.name, got, c.want)
		}
	}
}

func TestPlanIncidentRateLimit(t *testing.T) {
	now := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	settings := DefaultSettings()
	window := settings.IncidentWindow()
	ch := store.Channel{ID: 7, Enabled: true, MinSeverity: "info"}
	at := func(d time.Duration) *time.Time { t := now.Add(d); return &t }
	disk := store.Alert{ID: 1, Severity: "warning", Status: "firing", StartedAt: now.Add(-10 * time.Minute), FiringAt: at(-10 * time.Minute)}
	svc := store.Alert{ID: 2, Severity: "critical", Status: "firing", StartedAt: now.Add(-2 * time.Minute), FiringAt: at(-2 * time.Minute)}
	members := []store.Alert{disk, svc}
	due := map[int64]bool{1: true, 2: true}

	// nothing sent yet: one message with both alerts
	p := planIncident(ch, members, nil, due, settings, window, time.UTC, now)
	if len(p.send) != 2 || p.update || p.single {
		t.Fatalf("first message: %+v", p)
	}

	// the disk alert was sent 3 minutes ago: a further warning waits for the bundled update
	logs := map[int64][]store.AlertNotification{1: {{AlertID: 1, ChannelID: 7, First: now.Add(-3 * time.Minute), Last: now.Add(-3 * time.Minute)}}}
	svcWarn := svc
	svcWarn.Severity = "warning"
	if p := planIncident(ch, []store.Alert{disk, svcWarn}, logs, due, settings, window, time.UTC, now); len(p.send) != 0 {
		t.Fatalf("held: %+v", p)
	}
	// another channel never heard of the incident: not held
	other := store.Channel{ID: 8, Enabled: true, MinSeverity: "info"}
	if p := planIncident(other, members, logs, due, settings, window, time.UTC, now); len(p.send) != 2 {
		t.Fatalf("other channel: %+v", p)
	}
	// after the window: an update with the new alert, the disk alert as context
	logs[1][0].First, logs[1][0].Last = now.Add(-6*time.Minute), now.Add(-6*time.Minute)
	p = planIncident(ch, members, logs, due, settings, window, time.UTC, now)
	if len(p.send) != 1 || p.send[0].ID != 2 || !p.update || p.single || len(p.others) != 1 || p.others[0].ID != 1 {
		t.Fatalf("update: %+v", p)
	}

	// a lone alert keeps the usual message
	if p := planIncident(ch, []store.Alert{svc}, nil, due, settings, window, time.UTC, now); !p.single {
		t.Fatalf("single: %+v", p)
	}

	// a critical alert joining an incident the channel only knows warnings of is not held back
	warn2 := svc
	warn2.Severity = "warning"
	logs = map[int64][]store.AlertNotification{1: {{AlertID: 1, ChannelID: 7, First: now.Add(-time.Minute), Last: now.Add(-time.Minute)}}}
	if p := planIncident(ch, members, logs, due, settings, window, time.UTC, now); len(p.send) != 1 || p.send[0].ID != 2 {
		t.Fatalf("more severe alert held: %+v", p)
	}
	if p := planIncident(ch, []store.Alert{disk, warn2}, logs, due, settings, window, time.UTC, now); len(p.send) != 0 {
		t.Fatalf("alert of the same severity not held: %+v", p)
	}
}

func TestRenderIncident(t *testing.T) {
	now := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	v1, v2, th := 97.0, 0.0, 90.0
	disk := store.Alert{ID: 1, RuleKind: KindDiskFull, Severity: "warning", Status: "firing", Tenant: "acme", Site: "hq", Host: "srv-a",
		Subject: "/var", Value: &v1, Threshold: &th, StartedAt: now.Add(-5 * time.Minute)}
	svc := store.Alert{ID: 2, RuleKind: KindServiceDown, Severity: "critical", Status: "firing", Tenant: "acme", Site: "hq", Host: "srv-a",
		Subject: "nginx", Value: &v2, StartedAt: now.Add(-time.Minute)}
	m := RenderIncident("de", []store.Alert{disk, svc}, nil, []store.Alert{disk, svc}, nil, "Ironwatch", "https://iw.example", time.UTC, now)
	if m.Title != "[KRITISCH] srv-a: Laufwerk /var zu 97 % belegt (+1 weitere)" || m.Severity != notify.SeverityCritical {
		t.Fatalf("title: %q", m.Title)
	}
	for _, want := range []string{"2 Alarme mit vermutlich gleicher Ursache:", "- [WARNUNG] srv-a: Laufwerk /var zu 97 % belegt",
		"- [KRITISCH] srv-a: Dienst nginx läuft nicht", "Standort: hq"} {
		if !strings.Contains(m.Body, want) {
			t.Errorf("body misses %q:\n%s", want, m.Body)
		}
	}
	srvB := svc
	srvB.Host = "srv-b"
	u := RenderIncident("en", []store.Alert{srvB}, []store.Alert{disk}, []store.Alert{disk, srvB}, map[int64]bool{disk.ID: true}, "Ironwatch", "", time.UTC, now)
	if u.Title != "[CRITICAL] Incident site hq: 1 more alert" || !strings.Contains(u.Body, "New:") || !strings.Contains(u.Body, "Still open:") {
		t.Fatalf("update: %q\n%s", u.Title, u.Body)
	}
	// a repeat of known alerts is a reminder, not "new"
	r0 := RenderIncident("de", []store.Alert{svc}, []store.Alert{disk}, []store.Alert{disk, svc}, map[int64]bool{disk.ID: true, svc.ID: true}, "Ironwatch", "", time.UTC, now)
	if r0.Title != "[KRITISCH] Vorfall srv-a: 2 Alarme weiterhin offen" || strings.Contains(r0.Body, "Neu") || !strings.Contains(r0.Body, "Weiterhin offen:") {
		t.Fatalf("reminder: %q\n%s", r0.Title, r0.Body)
	}
	disk.Status, svc.Status = "resolved", "resolved"
	r := RenderIncidentResolved("de", []store.Alert{disk, svc}, "Ironwatch", "", time.UTC, now)
	if r.Title != "[BEHOBEN] Vorfall srv-a: alle 2 Alarme behoben" || r.Status != notify.StatusResolved {
		t.Fatalf("resolved: %q", r.Title)
	}
}

// incidentFixture has srv-a and srv-b at site hq and srv-c without a site, all reporting; CPU (warning) and
// memory (critical) rules fire at once.
func incidentFixture(t *testing.T) *fixture {
	f := newFixture(t)
	ctx := context.Background()
	for _, r := range []store.Rule{
		{Kind: KindCPUHigh, Enabled: true, Severity: "warning", Threshold: 90},
		{Kind: KindMemoryHigh, Enabled: true, Severity: "critical", Threshold: 90},
	} {
		if err := f.st.UpdateRule(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	f.src.hosts = []upstream.Host{
		{Tenant: "acme", Site: "hq", Host: "srv-a", LastSeen: f.now},
		{Tenant: "acme", Site: "hq", Host: "srv-b", LastSeen: f.now},
		{Tenant: "acme", Host: "srv-c", LastSeen: f.now},
	}
	f.src.results = map[string][]upstream.Sample{}
	return f
}

func (f *fixture) setUsage(cpu, mem map[string]float64) {
	f.src.mu.Lock()
	defer f.src.mu.Unlock()
	sample := func(host string, v float64) upstream.Sample {
		site := "hq"
		if host == "srv-c" {
			site = ""
		}
		return upstream.Sample{Labels: map[string]string{"tenant": "acme", "site": site, "host": host}, Value: v}
	}
	f.src.cpu = nil
	for h, v := range cpu {
		f.src.cpu = append(f.src.cpu, sample(h, v))
	}
	var m []upstream.Sample
	for h, v := range mem {
		m = append(m, sample(h, v))
	}
	f.src.results[MemoryQuery] = m
	for i := range f.src.hosts {
		f.src.hosts[i].LastSeen = f.now
	}
}

func titlesOf(msgs []notify.Message) string {
	var out []string
	for _, m := range msgs {
		out = append(out, m.Title)
	}
	return strings.Join(out, " | ")
}

// A cascade on one system is one incident: the first alert at once, later ones as one bundled update, one all-clear.
func TestIncidentNotifications(t *testing.T) {
	f := incidentFixture(t)

	f.setUsage(nil, map[string]float64{"srv-a": 97})
	f.eval()
	msgs := f.all.take()
	if len(msgs) != 1 || msgs[0].Title != "[KRITISCH] srv-a: Arbeitsspeicher zu 97 % belegt" {
		t.Fatalf("first alert as usual: %s", titlesOf(msgs))
	}

	// the CPU runs hot a minute later: held, then sent as one update after the window
	f.now = f.now.Add(time.Minute)
	f.setUsage(map[string]float64{"srv-a": 95}, map[string]float64{"srv-a": 97})
	f.eval()
	if m := f.all.take(); len(m) != 0 {
		t.Fatalf("no single message for the second alert: %s", titlesOf(m))
	}
	f.now = f.now.Add(4 * time.Minute)
	f.setUsage(map[string]float64{"srv-a": 95}, map[string]float64{"srv-a": 97})
	f.eval()
	msgs = f.all.take()
	if len(msgs) != 1 || msgs[0].Title != "[WARNUNG] Vorfall srv-a: 1 weiterer Alarm" ||
		!strings.Contains(msgs[0].Body, "Neu hinzugekommen:\n- [WARNUNG] srv-a: CPU-Auslastung 95 %") ||
		!strings.Contains(msgs[0].Body, "Weiterhin offen:\n- [KRITISCH] srv-a: Arbeitsspeicher zu 97 % belegt") {
		t.Fatalf("bundled update: %+v", msgs)
	}
	open := f.open()
	if len(open) != 2 || open[0].IncidentID == nil || open[1].IncidentID == nil || *open[0].IncidentID != *open[1].IncidentID {
		t.Fatalf("one incident: %+v", open)
	}

	// memory recovers: no message yet (the CPU alert concerns the channel); the CPU as well: one all-clear
	f.now = f.now.Add(time.Minute)
	f.setUsage(map[string]float64{"srv-a": 95}, nil)
	f.eval()
	if m := f.all.take(); len(m) != 0 {
		t.Fatalf("no all-clear while the incident is open: %s", titlesOf(m))
	}
	f.now = f.now.Add(time.Minute)
	f.setUsage(nil, nil)
	f.eval()
	msgs = f.all.take()
	if len(msgs) != 1 || msgs[0].Title != "[BEHOBEN] Vorfall srv-a: alle 2 Alarme behoben" {
		t.Fatalf("all-clear: %s", titlesOf(msgs))
	}
	if inc, _ := f.st.OpenIncidents(context.Background()); len(inc) != 0 {
		t.Fatalf("incident still open: %+v", inc)
	}

	// much later the same alert again: a new incident with the usual message
	f.now = f.now.Add(time.Hour)
	f.setUsage(map[string]float64{"srv-a": 95}, nil)
	f.eval()
	if m := f.all.take(); len(m) != 1 || m[0].Title != "[WARNUNG] srv-a: CPU-Auslastung 95 %" {
		t.Fatalf("new incident: %s", titlesOf(m))
	}
}

// Several systems of a site at once are one incident; a system without a site stays apart.
func TestIncidentSite(t *testing.T) {
	f := incidentFixture(t)
	f.setUsage(map[string]float64{"srv-a": 95, "srv-b": 96, "srv-c": 97}, map[string]float64{"srv-b": 98})
	f.eval()
	msgs := f.all.take()
	if len(msgs) != 2 {
		t.Fatalf("expected two messages: %s", titlesOf(msgs))
	}
	var site notify.Message
	for _, m := range msgs {
		if strings.Contains(m.Body, "srv-a") {
			site = m
		}
	}
	if !strings.HasPrefix(site.Title, "[KRITISCH] srv-b: Arbeitsspeicher zu 98 % belegt (+2 weitere)") ||
		!strings.Contains(site.Body, "srv-a: CPU") || !strings.Contains(site.Body, "srv-b: CPU") || strings.Contains(site.Body, "srv-c") {
		t.Fatalf("site incident: %q\n%s", site.Title, site.Body)
	}
	incs, err := f.st.OpenIncidents(context.Background())
	if err != nil || len(incs) != 2 {
		t.Fatalf("incidents: %+v %v", incs, err)
	}
	for _, inc := range incs {
		if inc.Site == "hq" && inc.Host != "" {
			t.Errorf("site incident keeps a host: %+v", inc)
		}
	}

	// the tenant channel (critical only, English) sees the memory alert in its message only
	acme := f.acme.take()
	if len(acme) != 1 || !strings.HasPrefix(acme[0].Title, "[CRITICAL] srv-b: memory 98 % used") {
		t.Fatalf("tenant channel: %s", titlesOf(acme))
	}

	// acknowledging the incident acknowledges its alerts
	user, _ := f.st.CreateUser(context.Background(), store.NewUser{Username: "op", PasswordHash: "x", Role: store.RoleOperator})
	n, err := f.st.AckIncident(context.Background(), *firstIncident(f, "srv-a"), user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Fatalf("acknowledged %d alerts, want 3", n)
	}
}

func firstIncident(f *fixture, host string) *int64 {
	for _, a := range f.open() {
		if a.Host == host {
			return a.IncidentID
		}
	}
	f.t.Fatalf("no alert on %s", host)
	return nil
}

// Switched off, every alert is notified on its own as before.
func TestIncidentsDisabled(t *testing.T) {
	f := incidentFixture(t)
	s := DefaultSettings()
	s.Incidents = false
	if err := f.st.PutSetting(context.Background(), SettingsKey, s, nil); err != nil {
		t.Fatal(err)
	}
	f.setUsage(map[string]float64{"srv-a": 95}, map[string]float64{"srv-a": 97})
	f.eval()
	if m := f.all.take(); len(m) != 2 {
		t.Fatalf("expected two single messages: %s", titlesOf(m))
	}
	for _, a := range f.open() {
		if a.IncidentID != nil {
			t.Fatalf("no incidents when switched off: %+v", a)
		}
	}
	f.now = f.now.Add(time.Minute)
	f.setUsage(nil, nil)
	f.eval()
	if m := f.all.take(); len(m) != 2 {
		t.Fatalf("expected two resolved messages: %s", titlesOf(m))
	}
}

// A channel for critical alerts learns that the critical alert of an incident is over while a warning of it stays
// open; the channel for all alerts gets its all-clear once everything is resolved.
func TestIncidentAllClearPerChannel(t *testing.T) {
	f := incidentFixture(t)
	ctx := context.Background()
	crit := &inbox{}
	if _, err := f.st.CreateChannel(ctx, store.ChannelInput{Name: "crit", Type: notify.TypeWebhook, Config: raw(notify.WebhookConfig{URL: webhook(t, crit)}),
		Enabled: true, MinSeverity: "critical", Locale: "de", SendResolved: true}); err != nil {
		t.Fatal(err)
	}
	f.setUsage(map[string]float64{"srv-a": 95}, map[string]float64{"srv-a": 97})
	f.eval()
	if m := crit.take(); len(m) != 1 || m[0].Title != "[KRITISCH] srv-a: Arbeitsspeicher zu 97 % belegt" {
		t.Fatalf("critical channel: %s", titlesOf(m))
	}
	if m := f.all.take(); len(m) != 1 || !strings.HasSuffix(m[0].Title, "(+1 weitere)") {
		t.Fatalf("all channel: %s", titlesOf(m))
	}

	// memory recovers, the CPU warning stays
	f.now = f.now.Add(time.Minute)
	f.setUsage(map[string]float64{"srv-a": 95}, nil)
	f.eval()
	if m := crit.take(); len(m) != 1 || m[0].Title != "[BEHOBEN] srv-a: Arbeitsspeicher zu 97 % belegt" {
		t.Fatalf("critical channel all-clear: %s", titlesOf(m))
	}
	if m := f.all.take(); len(m) != 0 {
		t.Fatalf("all channel waits for the incident: %s", titlesOf(m))
	}
	f.now = f.now.Add(time.Hour)
	f.setUsage(map[string]float64{"srv-a": 95}, nil)
	f.eval()
	if m := crit.take(); len(m) != 0 {
		t.Fatalf("all-clear sent twice: %s", titlesOf(m))
	}

	// the warning recovers: the incident's all-clear for the channel that got it, nothing more for the other
	f.now = f.now.Add(time.Minute)
	f.setUsage(nil, nil)
	f.eval()
	if m := f.all.take(); len(m) != 1 || m[0].Title != "[BEHOBEN] Vorfall srv-a: alle 2 Alarme behoben" {
		t.Fatalf("incident all-clear: %s", titlesOf(m))
	}
	if m := crit.take(); len(m) != 0 {
		t.Fatalf("critical channel told twice: %s", titlesOf(m))
	}
}

// Switching incidents off during an incident sends the resolved messages that were waiting; switching them on
// again does not repeat them.
func TestIncidentsSwitchedOffMidway(t *testing.T) {
	f := incidentFixture(t)
	ctx := context.Background()
	f.setUsage(map[string]float64{"srv-a": 95}, map[string]float64{"srv-a": 97})
	f.eval()
	if m := f.all.take(); len(m) != 1 {
		t.Fatalf("one incident message: %s", titlesOf(m))
	}
	// CPU recovers: waits for the incident
	f.now = f.now.Add(time.Minute)
	f.setUsage(nil, map[string]float64{"srv-a": 97})
	f.eval()
	if m := f.all.take(); len(m) != 0 {
		t.Fatalf("waits: %s", titlesOf(m))
	}

	s := DefaultSettings()
	s.Incidents = false
	if err := f.st.PutSetting(ctx, SettingsKey, s, nil); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(time.Minute)
	f.setUsage(nil, map[string]float64{"srv-a": 97})
	f.eval()
	if m := f.all.take(); len(m) != 1 || m[0].Title != "[BEHOBEN] srv-a: CPU-Auslastung 95 %" {
		t.Fatalf("waiting resolved message sent when switched off: %s", titlesOf(m))
	}

	s.Incidents = true
	if err := f.st.PutSetting(ctx, SettingsKey, s, nil); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(time.Minute)
	f.setUsage(nil, nil)
	f.eval()
	if m := f.all.take(); len(m) != 1 || m[0].Title != "[BEHOBEN] Vorfall srv-a: alle 2 Alarme behoben" {
		t.Fatalf("all-clear after switching on again: %s", titlesOf(m))
	}
	f.now = f.now.Add(time.Minute)
	f.eval()
	if m := f.all.take(); len(m) != 0 {
		t.Fatalf("sent twice: %s", titlesOf(m))
	}
}

// Another instance resolved an incident meanwhile: an alert does not join it but opens an incident of its own, and
// an incident with an open alert is not closed.
func TestIncidentStoreRaces(t *testing.T) {
	f := incidentFixture(t)
	ctx := context.Background()
	f.setUsage(map[string]float64{"srv-a": 95}, nil)
	f.eval()
	f.all.take()
	inc := *firstIncident(f, "srv-a")
	if ok, err := f.st.ResolveIncident(ctx, inc, f.now); err != nil || ok {
		t.Fatalf("closed an incident with a firing alert: %v %v", ok, err)
	}

	// a second alert that would join; meanwhile the incident is closed (simulated: resolve the CPU alert first)
	f.now = f.now.Add(time.Minute)
	f.setUsage(nil, nil)
	f.eval()
	if ok, err := f.st.ResolveIncident(ctx, inc, f.now); err != nil || ok {
		t.Fatalf("closed twice: %v %v", ok, err)
	}
	v := 97.0
	now := f.now
	id, err := f.st.InsertAlert(ctx, store.Alert{Fingerprint: "late", RuleKind: KindMemoryHigh, Severity: "critical", Status: "firing",
		Tenant: "acme", Site: "hq", Host: "srv-a", Value: &v, StartedAt: now, FiringAt: &now})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.JoinIncident(ctx, id, inc, "srv-a", now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("joined a resolved incident: %v", err)
	}
	f.engine.incidents = true
	if err := f.engine.updateIncidents(ctx, 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	a, err := f.st.AlertByID(ctx, id)
	if err != nil || a.IncidentID == nil || *a.IncidentID == inc {
		t.Fatalf("late alert needs an incident of its own: %+v %v", a, err)
	}
}
