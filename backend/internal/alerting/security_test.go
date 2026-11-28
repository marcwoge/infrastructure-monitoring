// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package alerting

import (
	"context"
	"testing"
	"time"

	"ironwatch/internal/security"
	"ironwatch/internal/store"
)

type secSource struct {
	fakeSource
	minLevel int
	since    time.Time
}

func (s *secSource) SecurityEvents(_ context.Context, minLevel int, since time.Time) ([]security.RuleHits, error) {
	s.minLevel, s.since = minLevel, since
	return []security.RuleHits{
		{Agent: "PVE01", RuleID: "5763", Description: "sshd: brute force", Level: 12, Count: 8},
		{Agent: "wazuh.manager", RuleID: "502", Level: 13, Count: 1},
	}, nil
}

func TestSecurityEventViolations(t *testing.T) {
	now := time.Now()
	src := &secSource{}
	hosts := []store.HostRecord{{Tenant: "acme", Site: "hq", Host: "pve01"}}
	v, err := violations(context.Background(), src, store.Rule{Kind: KindSecurityEvent, Threshold: 12}, hosts, now)
	if err != nil || len(v) != 2 {
		t.Fatalf("%v %+v", err, v)
	}
	if src.minLevel != 12 || now.Sub(src.since) != securityWindow {
		t.Errorf("queried level %d since %v", src.minLevel, now.Sub(src.since))
	}
	// the agent belongs to the registered system (case-insensitive); others are platform alerts
	if v[0].Tenant != "acme" || v[0].Host != "pve01" || v[0].Site != "hq" || v[0].Subject != "sshd: brute force" || v[0].Value != 12 {
		t.Errorf("%+v", v[0])
	}
	if v[1].Tenant != PlatformTenant || v[1].Subject != "rule 502" {
		t.Errorf("%+v", v[1])
	}
	// without the security module the rule finds nothing
	if v, err := violations(context.Background(), &fakeSource{}, store.Rule{Kind: KindSecurityEvent, Threshold: 12}, hosts, now); err != nil || len(v) != 0 {
		t.Errorf("%v %+v", err, v)
	}
	if Unit(KindSecurityEvent) != "level" {
		t.Error("unit")
	}
}

type exploitSource struct{ *fakeSource }

func (*exploitSource) ExploitedVulns(context.Context) ([]security.AgentCVE, error) {
	return []security.AgentCVE{{Agent: "PVE01", CVE: "CVE-2026-111497", Score: 7.5}}, nil
}

func TestExploitedVulnViolations(t *testing.T) {
	hosts := []store.HostRecord{{Tenant: "acme", Site: "hq", Host: "pve01"}}
	v, err := violations(context.Background(), &exploitSource{&fakeSource{}}, store.Rule{Kind: KindVulnExploited}, hosts, time.Now())
	if err != nil || len(v) != 1 || v[0].Tenant != "acme" || v[0].Host != "pve01" || v[0].Subject != "CVE-2026-111497" {
		t.Fatalf("%v %+v", err, v)
	}
	if Unit(KindVulnExploited) != "" {
		t.Error("the rule has no threshold")
	}
}

type eolSource struct{ *fakeSource }

func (*eolSource) EndOfLife(context.Context) ([]EOLHit, error) {
	return []EOLHit{
		{Agent: "PVE01", Subject: "Debian 11 (Bullseye)", DaysLeft: -84},
		{Agent: "pve01", Subject: ".NET 8.0 (LTS)", DaysLeft: 20},
		{Agent: "pve01", Subject: "Ubuntu 24.04", DaysLeft: 900},
		{Agent: "other", Subject: "Debian 12", DaysLeft: 5},
	}, nil
}

func TestSoftwareEOLViolations(t *testing.T) {
	hosts := []store.HostRecord{{Tenant: "acme", Site: "hq", Host: "pve01"}}
	v, err := violations(context.Background(), &eolSource{&fakeSource{}}, store.Rule{Kind: KindSoftwareEOL, Threshold: 30}, hosts, time.Now())
	if err != nil || len(v) != 3 {
		t.Fatalf("%v %+v", err, v)
	}
	if v[0].Tenant != "acme" || v[0].Host != "pve01" || v[0].Subject != "Debian 11 (Bullseye)" || v[0].Value != 0 {
		t.Errorf("ended: %+v", v[0])
	}
	if v[1].Value != 20 || v[2].Tenant != PlatformTenant {
		t.Errorf("%+v", v)
	}
	if Unit(KindSoftwareEOL) != "d" {
		t.Error("unit")
	}
}

// dirSource knows the Wazuh agents: two systems named web1 in different tenants, bound by their agent groups.
type dirSource struct{ secSource }

func (*dirSource) SecurityEvents(context.Context, int, time.Time) ([]security.RuleHits, error) {
	return []security.RuleHits{
		{AgentID: "001", Agent: "web1", RuleID: "1", Description: "acme event", Level: 12},
		{AgentID: "002", Agent: "web1", RuleID: "2", Description: "other event", Level: 12},
		{AgentID: "003", Agent: "web1", RuleID: "3", Description: "legacy agent", Level: 12},
	}, nil
}

func (*dirSource) WazuhAgents(context.Context) ([]security.Agent, error) {
	return []security.Agent{
		{ID: "001", Name: "web1", Groups: []string{"default", "ironwatch-acme"}},
		{ID: "002", Name: "web1", Groups: []string{"ironwatch-other"}},
		{ID: "003", Name: "web1", Groups: []string{"default"}},
	}, nil
}

func TestSecurityEventsByAgentGroup(t *testing.T) {
	hosts := []store.HostRecord{{Tenant: "acme", Site: "hq", Host: "web1"}, {Tenant: "other", Site: "dc", Host: "WEB1"}}
	v, err := violations(context.Background(), &dirSource{}, store.Rule{Kind: KindSecurityEvent, Threshold: 12}, hosts, time.Now())
	if err != nil || len(v) != 3 {
		t.Fatalf("%v %+v", err, v)
	}
	if v[0].Tenant != "acme" || v[0].Site != "hq" {
		t.Errorf("acme agent: %+v", v[0])
	}
	if v[1].Tenant != "other" || v[1].Site != "dc" || v[1].Host != "WEB1" {
		t.Errorf("other agent: %+v", v[1])
	}
	// an agent without tenant group whose name exists in two tenants belongs to neither
	if v[2].Tenant != PlatformTenant {
		t.Errorf("ambiguous legacy agent: %+v", v[2])
	}
}
