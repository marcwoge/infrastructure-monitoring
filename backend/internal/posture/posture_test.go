// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package posture

import (
	"fmt"
	"math"
	"reflect"
	"testing"
)

func cves(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("CVE-2026-%04d", i)
	}
	return out
}

func find(ds []Deduction, cat string) (Deduction, bool) {
	for _, d := range ds {
		if d.Category == cat {
			return d, true
		}
	}
	return Deduction{}, false
}

func TestScoreClean(t *testing.T) {
	r := Score(System{Host: "web1", Agent: "001", AgentStatus: "active", Wazuh: true}, DefaultWeights())
	if r.Score != 100 || len(r.Deductions) != 0 {
		t.Fatalf("clean system: %+v", r)
	}
}

func TestScoreDeductions(t *testing.T) {
	w := DefaultWeights()
	s := System{
		Host: "web1", Agent: "001", AgentStatus: "active", Wazuh: true,
		Exploited:   []string{"CVE-2026-0002", "CVE-2026-0001"},                // 2 × 15 = 30
		Critical:    3,                                                         // 3 × 4 = 12
		High:        25,                                                        // 25 × 1 = 25 → cap 10
		SoftwareEOL: []string{"Python 3.8"},                                    // 5
		SCA:         []SCAPolicy{{Name: "CIS", Pass: 70, Fail: 30, Score: 70}}, // 30 × 0.3 = 9
	}
	r := Score(s, w)
	// 100 - 30 - 12 - 10 - 5 - 9 = 34
	if r.Score != 34 {
		t.Fatalf("score %d, want 34: %+v", r.Score, r.Deductions)
	}
	want := []string{CatExploited, CatCritical, CatHigh, CatConfig, CatSoftwareEOL}
	var got []string
	for _, d := range r.Deductions {
		got = append(got, d.Category)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("order %v, want %v (by points)", got, want)
	}
	if d, _ := find(r.Deductions, CatHigh); !d.Capped || d.Points != 10 || d.Count != 25 {
		t.Errorf("high: %+v", d)
	}
	if d, _ := find(r.Deductions, CatExploited); !reflect.DeepEqual(d.Items, []string{"CVE-2026-0001", "CVE-2026-0002"}) || d.Capped {
		t.Errorf("exploited items must be sorted: %+v", d)
	}
	if d, _ := find(r.Deductions, CatConfig); d.Count != 30 || d.Points != 9 {
		t.Errorf("config audit: %+v", d)
	}
	// the sum of the deductions explains the score
	sum := 0.0
	for _, d := range r.Deductions {
		sum += d.Points
	}
	if int(math.Round(100-sum)) != r.Score {
		t.Errorf("deductions %v do not add up to score %d", sum, r.Score)
	}
}

func TestScoreDeterministic(t *testing.T) {
	s := System{Host: "a", Agent: "1", AgentStatus: "active", Wazuh: true, Exploited: cves(20), Likely: []string{"CVE-B", "CVE-A"},
		EventsHigh: []string{"r2", "r1"}, Alerts: []Alert{{ID: 2, Subject: "b"}, {ID: 1, Subject: "a"}}}
	first := Score(s, DefaultWeights())
	for range 20 {
		if again := Score(s, DefaultWeights()); !reflect.DeepEqual(first, again) {
			t.Fatalf("not deterministic:\n%+v\n%+v", first, again)
		}
	}
	if d, _ := find(first.Deductions, CatExploited); len(d.Items) != MaxItems || d.Count != 20 || d.Points != 45 || !d.Capped {
		t.Errorf("exploited: %+v", d)
	}
}

func TestScoreAgents(t *testing.T) {
	w := DefaultWeights()
	if r := Score(System{Host: "x", Wazuh: true}, w); r.Score != 75 || r.Deductions[0].Category != CatNoAgent {
		t.Errorf("no agent: %+v", r)
	}
	// without the security module a missing agent is not a finding (nothing could be known)
	if r := Score(System{Host: "x"}, w); r.Score != 100 {
		t.Errorf("no security module: %+v", r)
	}
	if r := Score(System{Host: "x", Agent: "7", AgentStatus: "disconnected", Wazuh: true}, w); r.Score != 90 || r.Deductions[0].Items[0] != "disconnected" {
		t.Errorf("disconnected agent: %+v", r)
	}
}

func TestScoreFloor(t *testing.T) {
	s := System{Host: "bad", Agent: "1", AgentStatus: "active", Wazuh: true, Exploited: cves(5), Critical: 10, High: 50,
		OSEOL: []string{"Debian 10"}, SoftwareEOL: cves(3), ImageExploited: cves(3), EventsCritical: []string{"x", "y"}}
	r := Score(s, DefaultWeights())
	if r.Score != 0 {
		t.Fatalf("score %d, want 0", r.Score)
	}
}

func TestAggregate(t *testing.T) {
	w := DefaultWeights()
	systems := []System{
		{Tenant: "acme", Host: "web1", Agent: "1", AgentStatus: "active", Wazuh: true, Exploited: []string{"CVE-1"}}, // 85
		{Tenant: "acme", Host: "db1", Agent: "2", AgentStatus: "active", Wazuh: true},                                // 100
		{Tenant: "acme", Host: "app1", Wazuh: true},                                                                  // 75
	}
	tn := Aggregate("acme", systems, w)
	if tn.Score == nil || *tn.Score != 87 { // (85+100+75)/3 = 86.67
		t.Fatalf("tenant score %v", tn.Score)
	}
	if tn.Systems[0].Host != "app1" || tn.Systems[2].Host != "db1" {
		t.Errorf("systems must be ordered by score: %v, %v, %v", tn.Systems[0].Host, tn.Systems[1].Host, tn.Systems[2].Host)
	}
	// each category's share: its points over all systems / number of systems
	if d, _ := find(tn.Deductions, CatNoAgent); d.Points != 8.3 || d.Count != 1 {
		t.Errorf("no agent share: %+v", d)
	}
	if d, _ := find(tn.Deductions, CatExploited); d.Points != 5 || d.Count != 1 {
		t.Errorf("exploited share: %+v", d)
	}
	if e := Aggregate("empty", nil, w); e.Score != nil || len(e.Deductions) != 0 {
		t.Errorf("tenant without systems: %+v", e)
	}
}

func TestAggregateScalesOverflow(t *testing.T) {
	// a system with more than 100 points of deductions counts them scaled down to 100: the shares still add up
	bad := System{Tenant: "t", Host: "bad", Agent: "1", AgentStatus: "active", Wazuh: true, Exploited: cves(5), Critical: 10,
		OSEOL: []string{"x"}, ImageExploited: cves(3)} // 45+20+20+30 = 115
	tn := Aggregate("t", []System{bad}, DefaultWeights())
	sum := 0.0
	for _, d := range tn.Deductions {
		sum += d.Points
	}
	if *tn.Score != 0 || math.Abs(sum-100) > 0.2 {
		t.Errorf("score %d, shares %.1f (want 100)", *tn.Score, sum)
	}
}

func TestMappingFile(t *testing.T) {
	m, err := loadMapping()
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, f := range m.Frameworks {
		ids[f.ID] = true
	}
	if !ids["cis-v8"] || !ids["iso27001-annex-a"] {
		t.Fatalf("frameworks: %v", ids)
	}
	for _, f := range m.Frameworks {
		if f.ID == "cis-v8" && len(f.Controls) != 18 {
			t.Errorf("CIS Controls v8 has 18 controls, mapping lists %d", len(f.Controls))
		}
	}
	var bad mappingFile
	if err := parseMapping([]byte("frameworks:\n  - id: x\n    name: X\n    controls:\n      - id: '1'\n        title: {en: a, de: b}\n        signals: [nonsense]\n"), &bad); err == nil {
		t.Error("unknown signals must be rejected")
	}
}

func TestCompliance(t *testing.T) {
	w := DefaultWeights()
	tn := Aggregate("acme", []System{
		{Tenant: "acme", Host: "web1", Agent: "1", AgentStatus: "active", Wazuh: true, Exploited: []string{"CVE-1"},
			SCA: []SCAPolicy{{Name: "CIS", Pass: 100, Fail: 0, Score: 100}}},
	}, w)
	fws, err := Compliance(tn, Coverage{Wazuh: true, SCA: true, KEV: true})
	if err != nil {
		t.Fatal(err)
	}
	status := map[string]string{}
	for _, f := range fws {
		for _, c := range f.Controls {
			status[f.ID+"/"+c.ID] = c.Status
		}
	}
	for ctl, want := range map[string]string{
		"cis-v8/1":                StatusOK,         // the only system has an active agent
		"cis-v8/3":                StatusNotCovered, // no Ironwatch data
		"cis-v8/4":                StatusOK,         // configuration audit passed
		"cis-v8/7":                StatusFindings,   // exploited vulnerability
		"cis-v8/16":               StatusNoData,     // no image scans in this tenant
		"cis-v8/17":               StatusOK,         // no unacknowledged alerts
		"iso27001-annex-a/A.8.8":  StatusFindings,
		"iso27001-annex-a/A.8.13": StatusNotCovered,
	} {
		if status[ctl] != want {
			t.Errorf("%s: %q, want %q", ctl, status[ctl], want)
		}
	}
	// without the security module nothing that depends on it may look fine
	fws, _ = Compliance(Aggregate("acme", []System{{Tenant: "acme", Host: "web1"}}, w), Coverage{})
	for _, f := range fws {
		for _, c := range f.Controls {
			if c.Status == StatusFindings {
				t.Errorf("%s %s: findings without data", f.ID, c.ID)
			}
			for _, s := range c.Signals {
				if s.ID != "assets" && s.ID != "alert_handling" && s.Status != StatusNoData {
					t.Errorf("%s %s: signal %s is %s without the security module", f.ID, c.ID, s.ID, s.Status)
				}
			}
		}
	}
}
