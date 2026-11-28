// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package alerting

import (
	"context"
	"strings"
	"testing"
	"time"

	"ironwatch/internal/notify"
	"ironwatch/internal/store"
	"ironwatch/internal/upstream"
)

// Only critical alerts are repeated by default: a warning arrives once, however long it stays open.
func TestRepeatOnlyCritical(t *testing.T) {
	f := newFixture(t)
	f.src.hosts = []upstream.Host{{Tenant: "acme", Host: "srv-a", LastSeen: f.now.Add(-10 * time.Minute)}}
	f.src.results = map[string][]upstream.Sample{svcLinuxQuery: {
		{Labels: map[string]string{"tenant": "acme", "host": "srv-b", "name": "nginx.service", "state": "failed"}, Value: 1},
	}}
	f.eval()
	f.now = f.now.Add(6 * time.Minute) // the service rule waits 5 minutes
	f.eval()
	first := f.all.take()
	if len(first) != 2 {
		t.Fatalf("host down and service down expected: %+v", first)
	}
	f.now = f.now.Add(241 * time.Minute)
	f.eval()
	again := f.all.take()
	if len(again) != 1 || !strings.Contains(again[0].Title, "srv-a ist nicht erreichbar") {
		t.Fatalf("only the critical alert repeats after 4 h: %+v", again)
	}

	// an administrator can have warnings repeated as well
	if err := f.st.PutSetting(context.Background(), SettingsKey, Settings{RepeatMinutes: 240, RepeatSeverity: notify.SeverityWarning, DigestTime: "08:00", Timezone: "Europe/Berlin"}, nil); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(241 * time.Minute)
	f.eval()
	if m := f.all.take(); len(m) != 2 {
		t.Fatalf("warnings repeat with repeatSeverity warning: %+v", m)
	}
}

// Boot-order units such as systemd-networkd-wait-online fail in containers without anything being broken.
func TestWaitOnlineUnitsIgnored(t *testing.T) {
	f := newFixture(t)
	f.src.results = map[string][]upstream.Sample{svcLinuxQuery: {
		{Labels: map[string]string{"tenant": "acme", "host": "ct-1", "name": "systemd-networkd-wait-online.service", "state": "failed"}, Value: 1},
		{Labels: map[string]string{"tenant": "acme", "host": "ct-1", "name": "NetworkManager-wait-online.service", "state": "failed"}, Value: 1},
	}}
	f.eval()
	f.now = f.now.Add(10 * time.Minute)
	f.eval()
	if open := f.open(); len(open) != 0 {
		t.Fatalf("wait-online units must not alert: %+v", open)
	}
	states, err := ServiceStates(context.Background(), func(_ context.Context, q string) ([]upstream.Sample, error) {
		return f.src.results[q], nil
	}, nil)
	if err != nil || len(states) != 2 || !states[0].Ignored || !states[0].DefaultIgnored {
		t.Fatalf("shown as ignored by default: %+v %v", states, err)
	}
}

// The daily summary lists all open alerts – also hints below the channel's minimum severity – once a day after
// the configured local time.
func TestDailyDigest(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	digest := &inbox{}
	if _, err := f.st.CreateChannel(ctx, store.ChannelInput{
		Name: "digest", Type: notify.TypeWebhook, Config: raw(notify.WebhookConfig{URL: webhook(t, digest)}), Enabled: true,
		MinSeverity: "critical", Locale: "de", Digest: true,
	}); err != nil {
		t.Fatal(err)
	}
	// 2026-10-15 05:00 UTC = 07:00 in Berlin: before the summary time (08:00)
	f.now = time.Date(2026, 10, 15, 5, 0, 0, 0, time.UTC)
	f.src.results = map[string][]upstream.Sample{svcLinuxQuery: {
		{Labels: map[string]string{"tenant": "acme", "host": "srv-b", "name": "nginx.service", "state": "failed"}, Value: 1},
	}}
	f.eval()
	f.now = f.now.Add(6 * time.Minute)
	f.eval()
	if m := digest.take(); len(m) != 0 {
		t.Fatalf("a warning does not reach a critical-only channel, no summary before 08:00: %+v", m)
	}

	f.now = time.Date(2026, 10, 15, 6, 1, 0, 0, time.UTC) // 08:01 in Berlin
	f.eval()
	m := digest.take()
	if len(m) != 1 || m[0].Status != notify.StatusDigest || !strings.Contains(m[0].Title, "Tagesübersicht – 0 kritisch, 1 Warnungen, 0 Hinweise") ||
		!strings.Contains(m[0].Body, "[WARNUNG]") || !strings.Contains(m[0].Body, "srv-b: Dienst nginx.service läuft nicht") {
		t.Fatalf("summary: %+v", m)
	}
	f.now = f.now.Add(3 * time.Hour)
	f.eval()
	if m := digest.take(); len(m) != 0 {
		t.Fatal("once a day")
	}
	f.now = f.now.Add(24 * time.Hour)
	f.eval()
	if m := digest.take(); len(m) != 1 {
		t.Fatalf("next day again: %+v", m)
	}
	// nothing open: no empty summary
	f.src.mu.Lock()
	f.src.results = nil
	f.src.mu.Unlock()
	f.eval()
	f.now = f.now.Add(24 * time.Hour)
	f.eval()
	if m := digest.take(); len(m) != 0 {
		t.Fatalf("no summary without open alerts: %+v", m)
	}
}

// Open alerts follow a change of their rule's severity (e.g. end of support downgraded to a hint).
func TestOpenAlertsFollowRuleSeverity(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.src.results = map[string][]upstream.Sample{svcLinuxQuery: {
		{Labels: map[string]string{"tenant": "acme", "host": "srv-b", "name": "nginx.service", "state": "failed"}, Value: 1},
	}}
	f.eval()
	if err := f.st.UpdateRule(ctx, store.Rule{Kind: KindServiceDown, Enabled: true, Severity: "info", ForSeconds: 300}); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(time.Minute)
	f.eval()
	if open := f.open(); len(open) != 1 || open[0].Severity != "info" {
		t.Fatalf("%+v", open)
	}
}

func TestEOLHeadline(t *testing.T) {
	v0, v12 := 0.0, 12.0
	base := store.Alert{RuleKind: KindSoftwareEOL, Severity: "info", Host: "inventory", Subject: "Debian 10 (Buster)", StartedAt: time.Now()}
	ended, soon := base, base
	ended.Value, soon.Value = &v0, &v12
	loc := time.UTC
	if m := Render("de", ended, notify.StatusFiring, "Ironwatch", "", loc, time.Now()); m.Title != "[INFO] inventory: Herstellersupport für Debian 10 (Buster) ist beendet" {
		t.Errorf("ended: %q", m.Title)
	}
	if m := Render("de", soon, notify.StatusFiring, "Ironwatch", "", loc, time.Now()); m.Title != "[INFO] inventory: Herstellersupport für Debian 10 (Buster) endet in 12 Tagen" {
		t.Errorf("soon: %q", m.Title)
	}
	if m := Render("en", ended, notify.StatusFiring, "Ironwatch", "", loc, time.Now()); m.Title != "[INFO] inventory: vendor support for Debian 10 (Buster) has ended" {
		t.Errorf("en: %q", m.Title)
	}
}
