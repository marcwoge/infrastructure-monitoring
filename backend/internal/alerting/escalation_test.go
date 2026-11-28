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

func (f *fixture) channel(name string, in *inbox, after int, sched *store.Schedule) {
	f.t.Helper()
	_, err := f.st.CreateChannel(context.Background(), store.ChannelInput{
		Name: name, Type: notify.TypeWebhook, Config: raw(notify.WebhookConfig{URL: webhook(f.t, in)}), Enabled: true,
		MinSeverity: "info", Locale: "de", SendResolved: true, EscalateAfterMinutes: after, Schedule: sched,
	})
	if err != nil {
		f.t.Fatal(err)
	}
}

func TestEscalationStepsStopOnAck(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	oncall, lead := &inbox{}, &inbox{}
	f.channel("oncall", oncall, 15, nil)
	f.channel("lead", lead, 60, nil)

	f.src.hosts = []upstream.Host{{Tenant: "acme", Host: "srv-a", LastSeen: f.now.Add(-10 * time.Minute)}}
	f.eval()
	if len(f.all.take()) != 1 || len(oncall.take()) != 0 || len(lead.take()) != 0 {
		t.Fatal("only the immediate channel is notified at first")
	}

	f.now = f.now.Add(10 * time.Minute)
	f.eval()
	if len(oncall.take()) != 0 {
		t.Fatal("escalated too early")
	}
	f.now = f.now.Add(6 * time.Minute)
	f.eval()
	m := oncall.take()
	if len(m) != 1 || !strings.Contains(m[0].Body, "Eskalation: seit 16 Min. nicht bestätigt") {
		t.Fatalf("first escalation step: %+v", m)
	}
	if len(f.all.take()) != 0 || len(lead.take()) != 0 {
		t.Fatal("other channels must not be notified again")
	}
	f.eval()
	if len(oncall.take()) != 0 {
		t.Fatal("escalation step sent twice")
	}

	// the alert is acknowledged before the second step: no further escalation
	user, _ := f.st.CreateUser(ctx, store.NewUser{Username: "op", PasswordHash: "x", Role: store.RoleOperator})
	a := f.open()[0]
	if err := f.st.AckAlert(ctx, a.ID, user.ID); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(2 * time.Hour)
	f.eval()
	if len(lead.take()) != 0 || len(oncall.take()) != 0 || len(f.all.take()) != 0 {
		t.Fatal("acknowledged alerts must not escalate or repeat")
	}

	log, err := f.st.AlertNotifications(ctx, []int64{a.ID})
	if err != nil {
		t.Fatal(err)
	}
	// "acme" is the tenant channel of the fixture (critical alerts of tenant acme)
	if got := log[a.ID]; len(got) != 3 || got[0].Channel != "acme" || got[1].Channel != "all" || got[2].Channel != "oncall" {
		t.Fatalf("notification log: %+v", got)
	}

	// resolved goes to the channels that were notified, not to the step that never fired
	f.src.hosts[0].LastSeen = f.now
	f.eval()
	if len(f.all.take()) != 1 || len(oncall.take()) != 1 || len(lead.take()) != 0 {
		t.Fatal("resolved message only to notified channels")
	}
}

func TestEscalationRepeatsPerChannel(t *testing.T) {
	f := newFixture(t)
	if err := f.st.PutSetting(context.Background(), SettingsKey, Settings{RepeatMinutes: 60, Timezone: "Europe/Berlin"}, nil); err != nil {
		t.Fatal(err)
	}
	oncall := &inbox{}
	f.channel("oncall", oncall, 30, nil)
	f.src.hosts = []upstream.Host{{Tenant: "acme", Host: "srv-a", LastSeen: f.now.Add(-10 * time.Minute)}}
	f.eval()
	f.all.take()
	f.now = f.now.Add(30 * time.Minute)
	f.eval()
	if len(oncall.take()) != 1 || len(f.all.take()) != 0 {
		t.Fatal("escalation after 30 minutes")
	}
	f.now = f.now.Add(31 * time.Minute) // 61 min: repeat for "all", the escalation channel only 31 min ago
	f.eval()
	if len(f.all.take()) != 1 || len(oncall.take()) != 0 {
		t.Fatal("repeat interval counts per channel")
	}
	f.now = f.now.Add(30 * time.Minute)
	f.eval()
	if len(oncall.take()) != 1 || len(f.all.take()) != 0 {
		t.Fatal("escalation channel repeats on its own interval")
	}
}

func TestOnCallSchedule(t *testing.T) {
	f := newFixture(t)
	night := &inbox{}
	// f.now is Thursday 12:00 UTC = 14:00 Europe/Berlin
	f.channel("night", night, 0, &store.Schedule{From: "18:00", To: "08:00"})
	f.src.hosts = []upstream.Host{{Tenant: "acme", Host: "srv-a", LastSeen: f.now.Add(-10 * time.Minute)}}
	f.eval()
	if len(f.all.take()) != 1 || len(night.take()) != 0 {
		t.Fatal("outside on-call hours only the other channel is notified")
	}
	f.now = f.now.Add(4 * time.Hour) // 18:00 Berlin
	f.eval()
	if len(night.take()) != 1 {
		t.Fatal("notified when on-call hours begin")
	}
}
