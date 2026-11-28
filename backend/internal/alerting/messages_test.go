// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package alerting

import (
	"strings"
	"testing"
	"time"

	"ironwatch/internal/notify"
	"ironwatch/internal/store"
)

func f64(v float64) *float64 { return &v }

func TestRender(t *testing.T) {
	berlin, _ := time.LoadLocation("Europe/Berlin")
	start := time.Date(2026, 10, 15, 10, 0, 0, 0, time.UTC)
	disk := store.Alert{RuleKind: KindDiskCritical, Severity: "critical", Tenant: "acme", Site: "hq", Host: "srv-a", Subject: "C:", Value: f64(96.4), Threshold: f64(95), StartedAt: start}

	m := Render("de", disk, notify.StatusFiring, "Acme Monitor", "https://mon.example/", berlin, start)
	if m.Title != "[KRITISCH] srv-a: Laufwerk C: zu 96 % belegt" || m.Link != "https://mon.example/#/alerts" || m.Product != "Acme Monitor" {
		t.Fatalf("%+v", m)
	}
	for _, want := range []string{"Aktueller Wert: 96 % (Schwelle: 95 %)", "Mandant: acme", "Standort: hq", "Beginn: 15.10.2026 12:00 CEST"} {
		if !strings.Contains(m.Body, want) {
			t.Errorf("body misses %q:\n%s", want, m.Body)
		}
	}

	end := start.Add(2*time.Hour + 5*time.Minute)
	disk.ResolvedAt = &end
	m = Render("en", disk, notify.StatusResolved, "Acme Monitor", "", time.UTC, end)
	if m.Title != "[RESOLVED] srv-a: disk C: 96 % full" || !strings.Contains(m.Body, "Duration: 2 h 5 min") || m.Link != "" {
		t.Fatalf("%+v", m)
	}

	down := store.Alert{RuleKind: KindHostDown, Severity: "critical", Host: "srv-b", Value: f64(1500), StartedAt: start}
	if m := Render("de", down, notify.StatusFiring, "X", "", time.UTC, start); !strings.Contains(m.Body, "Seit 1 Tg. 1 Std. keine Daten mehr.") {
		t.Fatalf("%q", m.Body)
	}
	// unknown locale falls back to German
	if m := Render("fr", down, notify.StatusFiring, "X", "", time.UTC, start); !strings.HasPrefix(m.Title, "[KRITISCH]") {
		t.Fatal(m.Title)
	}
	if m := RenderTest("en", "Acme", ""); m.Title != "Test message from Acme" || m.Status != notify.StatusTest {
		t.Fatalf("%+v", m)
	}
}

func TestSettingsLocation(t *testing.T) {
	if (Settings{Timezone: "Nowhere/Invalid"}).Location() != time.UTC {
		t.Fatal("invalid zone must fall back to UTC")
	}
	if DefaultSettings().Location().String() != "Europe/Berlin" {
		t.Fatal("default zone")
	}
}
