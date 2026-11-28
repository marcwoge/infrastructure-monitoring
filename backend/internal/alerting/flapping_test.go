// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package alerting

import (
	"context"
	"sync"
	"testing"
	"time"

	"ironwatch/internal/notify"
	"ironwatch/internal/security"
	"ironwatch/internal/store"
)

// scanSource returns security events and exploited vulnerabilities that the test switches on and off.
type scanSource struct {
	*fakeSource
	mu     sync.Mutex
	vulns  []security.AgentCVE
	events []security.RuleHits
}

func (s *scanSource) ExploitedVulns(context.Context) ([]security.AgentCVE, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.vulns, nil
}

func (s *scanSource) SecurityEvents(context.Context, int, time.Time) ([]security.RuleHits, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.events, nil
}

func (s *scanSource) set(vulns []security.AgentCVE, events []security.RuleHits) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.vulns, s.events = vulns, events
}

// Seen in a test environment: an exploited vulnerability "resolved" and fired again a minute later when the scan results
// were briefly missing, and a security event was "resolved" ten minutes after it happened.
func TestNoResolvedMailsForScanGapsAndEvents(t *testing.T) {
	f := newFixture(t)
	src := &scanSource{fakeSource: f.src}
	f.engine.src = src
	ctx := context.Background()
	for _, k := range []string{KindVulnExploited, KindSecurityEvent} {
		if err := f.st.UpdateRule(ctx, store.Rule{Kind: k, Enabled: true, Severity: "critical", Threshold: 12}); err != nil {
			t.Fatal(err)
		}
	}
	vuln := []security.AgentCVE{{Agent: "pve01", CVE: "CVE-2026-111497", Score: 9.8}}
	event := []security.RuleHits{{Agent: "srv-01", RuleID: "23505", Description: "CVE-2026-0001 affects example-package", Level: 13}}

	src.set(vuln, event)
	f.eval()
	if m := f.all.take(); len(m) != 2 || m[0].Status != notify.StatusFiring || m[1].Status != notify.StatusFiring {
		t.Fatalf("%+v", m)
	}

	// the scan results are missing for one run, the event leaves its window
	f.now = f.now.Add(10 * time.Minute)
	src.set(nil, nil)
	f.eval()
	open := f.open()
	if len(open) != 1 || open[0].RuleKind != KindVulnExploited {
		t.Fatalf("the vulnerability must stay open, the event close: %+v", open)
	}
	if m := f.all.take(); len(m) != 0 {
		t.Fatalf("no resolved message for a scan gap or an expired event: %+v", m)
	}

	// back a minute later: the same alert, no new message
	f.now = f.now.Add(time.Minute)
	src.set(vuln, nil)
	f.eval()
	if o := f.open(); len(o) != 1 || o[0].ID != open[0].ID {
		t.Fatalf("%+v", o)
	}
	if m := f.all.take(); len(m) != 0 {
		t.Fatalf("%+v", m)
	}

	// really fixed: resolved after 30 minutes without it, with one resolved message
	src.set(nil, nil)
	f.now = f.now.Add(29 * time.Minute)
	f.eval()
	if len(f.open()) != 1 {
		t.Fatal("resolved too early")
	}
	f.now = f.now.Add(2 * time.Minute)
	f.eval()
	if len(f.open()) != 0 {
		t.Fatal("not resolved")
	}
	if m := f.all.take(); len(m) != 1 || m[0].Status != notify.StatusResolved {
		t.Fatalf("%+v", m)
	}

	// a disabled rule resolves at once
	src.set(vuln, nil)
	f.eval()
	f.all.take()
	if err := f.st.UpdateRule(ctx, store.Rule{Kind: KindVulnExploited, Enabled: false, Severity: "critical"}); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(time.Minute)
	f.eval()
	if len(f.open()) != 0 {
		t.Fatal("disabled rule must resolve its alerts")
	}
}
