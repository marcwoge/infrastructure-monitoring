// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package alerting

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"ironwatch/internal/notify"
	"ironwatch/internal/store"
	"ironwatch/internal/upstream"
)

func TestServerRoleRules(t *testing.T) {
	l := func(key, subject string) map[string]string {
		return map[string]string{"tenant": "acme", "site": "hq", "host": "dc01", key: subject}
	}
	src := &fakeSource{results: map[string][]upstream.Sample{
		adReplicationQuery:     {{Labels: l("partner", "DC02"), Value: 0}, {Labels: l("partner", "DC03"), Value: 14}},
		dhcpScopeQuery:         {{Labels: l("scope", "10.0.0.0"), Value: 92.4}, {Labels: l("scope", "10.0.10.0"), Value: 6}},
		hypervReplicationQuery: {{Labels: l("vm", "DC02"), Value: 0}, {Labels: l("vm", "Web01"), Value: 1}},
		vmHeartbeatQuery:       {{Labels: l("vm", "DC02"), Value: 1}, {Labels: l("vm", "Web01"), Value: 0}},
		hypervCheckpointQuery:  {{Labels: l("vm", "Web01"), Value: 14}, {Labels: l("vm", "Linux-Test"), Value: 1}},
		adSysvolQuery:          {{Labels: map[string]string{"tenant": "acme", "site": "hq", "host": "dc01"}, Value: 0}},
		dhcpFailoverQuery:      {{Labels: l("relationship", "dhcp01-dhcp02"), Value: 0}, {Labels: l("relationship", "dhcp03-dhcp04"), Value: 1}},
		roleQueryQuery:         {{Labels: l("role", "Active Directory"), Value: 1}, {Labels: l("role", "DHCP server"), Value: 0}},
	}}
	now := time.Now()
	for kind, c := range map[string]struct {
		threshold float64
		want      string
	}{
		KindADReplication:     {1, "[DC03]"},
		KindADSysvol:          {0, "[]"},
		KindDHCPFailover:      {0, "[dhcp01-dhcp02]"},
		KindRoleQuery:         {0, "[DHCP server]"},
		KindDHCPScopeFull:     {90, "[10.0.0.0]"},
		KindHyperVReplication: {0, "[Web01]"},
		KindVMHeartbeat:       {0, "[Web01]"},
		KindHyperVCheckpoint:  {7, "[Web01]"},
	} {
		v, err := violations(context.Background(), src, store.Rule{Kind: kind, Threshold: c.threshold}, nil, now)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, x := range v {
			if x.Tenant != "acme" || x.Site != "hq" || x.Host != "dc01" {
				t.Errorf("%s: %+v", kind, x)
			}
			got = append(got, x.Subject)
		}
		if fmt.Sprint(got) != c.want {
			t.Errorf("%s: %v, want %s", kind, got, c.want)
		}
	}
	for kind, unit := range map[string]string{KindADReplication: UnitCount, KindADSysvol: "", KindDHCPFailover: "", KindRoleQuery: "", KindDHCPScopeFull: "%", KindHyperVReplication: "", KindVMHeartbeat: "",
		KindHyperVCheckpoint: "d"} {
		if Unit(kind) != unit {
			t.Errorf("unit of %s: %q", kind, Unit(kind))
		}
	}
	for _, c := range []struct {
		kind, severity, subject, locale string
		value                           float64
		want                            string
	}{
		{KindADReplication, "critical", "DC03", "de", 14, "[KRITISCH] dc01: Active-Directory-Replikation von DC03 schlägt fehl (14 Fehlversuche in Folge)"},
		{KindDHCPScopeFull, "warning", "10.0.0.0", "en", 92.4, "[WARNING] dc01: DHCP scope 10.0.0.0 is 92 % in use"},
		{KindHyperVReplication, "critical", "Web01", "de", 1, "[KRITISCH] dc01: Hyper-V-Replikation der VM Web01 ist kritisch"},
		{KindVMHeartbeat, "warning", "Web01", "en", 0, "[WARNING] dc01: VM Web01 no longer responds (heartbeat lost)"},
		{KindADSysvol, "warning", "", "de", 0, "[WARNUNG] dc01: Domänencontroller gibt SYSVOL/NETLOGON nicht frei"},
		{KindDHCPFailover, "warning", "dhcp01-dhcp02", "en", 0, "[WARNING] dc01: DHCP failover dhcp01-dhcp02 is not in its normal state"},
		{KindRoleQuery, "warning", "DHCP server", "de", 0, "[WARNUNG] dc01: Abfrage der Serverrolle DHCP server schlägt fehl"},
		{KindHyperVCheckpoint, "info", "Web01", "de", 14, "[INFO] dc01: VM Web01 hat einen Prüfpunkt von vor 14 Tagen"},
		{KindHyperVCheckpoint, "info", "Web01", "en", 14, "[INFO] dc01: VM Web01 has a checkpoint from 14 days ago"},
	} {
		m := Render(c.locale, store.Alert{RuleKind: c.kind, Severity: c.severity, Tenant: "acme", Host: "dc01", Subject: c.subject,
			Value: &c.value, StartedAt: now}, notify.StatusFiring, "Ironwatch", "", time.UTC, now)
		if !strings.HasPrefix(m.Title, c.want) {
			t.Errorf("%s: %s", c.kind, m.Title)
		}
	}
	// the replication threshold counts failures in a row
	th, v := 1.0, 14.0
	m := Render("de", store.Alert{RuleKind: KindADReplication, Severity: "critical", Host: "dc01", Subject: "DC03", Value: &v,
		Threshold: &th, StartedAt: now}, notify.StatusFiring, "Ironwatch", "", time.UTC, now)
	if !strings.Contains(m.Body, "Aktueller Wert: 14 (Schwelle: 1)") {
		t.Errorf("body: %s", m.Body)
	}
}
