// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package alerting

import (
	"context"
	"testing"
	"time"

	"ironwatch/internal/store"
	"ironwatch/internal/upstream"
)

func TestServiceDownAlerts(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.src.results = map[string][]upstream.Sample{
		svcLinuxQuery: {
			{Labels: map[string]string{"tenant": "acme", "host": "srv-a", "name": "nginx.service", "state": "failed"}, Value: 1},
			{Labels: map[string]string{"tenant": "acme", "host": "srv-a", "name": "networking.service", "state": "failed"}, Value: 1},
			{Labels: map[string]string{"tenant": "acme", "host": "srv-a", "name": "cron.service", "state": "active"}, Value: 1},
		},
		svcWinState:     {{Labels: map[string]string{"tenant": "acme", "host": "win-a", "name": "w3svc", "state": "stopped"}, Value: 1}},
		svcWinStartMode: {{Labels: map[string]string{"tenant": "acme", "host": "win-a", "name": "w3svc", "start_mode": "auto"}, Value: 1}},
		svcWinInfo:      {{Labels: map[string]string{"tenant": "acme", "host": "win-a", "name": "w3svc", "display_name": "IIS"}, Value: 1}},
		svcWinUsual:     {{Labels: map[string]string{"tenant": "acme", "host": "win-a", "name": "w3svc"}, Value: 0.98}},
	}
	if err := f.st.AddServiceIgnore(ctx, store.ServiceIgnore{Tenant: "acme", Host: "SRV-A", Service: "networking.service"}); err != nil {
		t.Fatal(err)
	}
	f.eval()
	// pending for 5 minutes (default duration), then firing
	f.now = f.now.Add(6 * time.Minute)
	f.eval()
	open := f.open()
	got := map[string]string{}
	for _, a := range open {
		if a.RuleKind == KindServiceDown {
			got[a.Host+" "+a.Subject] = a.Status
		}
	}
	if len(got) != 2 || got["srv-a nginx.service"] != "firing" || got["win-a IIS (w3svc)"] != "firing" {
		t.Fatalf("ignored services must not alert: %v", got)
	}
	if m := f.all.take(); len(m) != 2 || m[0].Title == "" {
		t.Fatalf("%+v", m)
	}
	// nginx runs again → resolved
	f.src.mu.Lock()
	f.src.results[svcLinuxQuery][0].Labels = map[string]string{"tenant": "acme", "host": "srv-a", "name": "nginx.service", "state": "active"}
	f.src.mu.Unlock()
	f.now = f.now.Add(time.Minute)
	f.eval()
	for _, a := range f.open() {
		if a.Subject == "nginx.service" {
			t.Fatal("not resolved")
		}
	}
	if Unit(KindServiceDown) != "" {
		t.Error("unit")
	}
}
