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

func sumPoints(ds []Deduction) float64 {
	n := 0
	for _, d := range ds {
		n += int(math.Round(d.Points * 10))
	}
	return float64(n) / 10
}

func TestClassify(t *testing.T) {
	var s System
	s.Classify("CVE-K", "medium", true, 0.5) // exploited, whatever else
	s.Classify("CVE-E", "low", false, 0.2)   // likely exploited, also with a low CVSS
	s.Classify("CVE-C", "critical", false, 0.01)
	s.Classify("CVE-C", "critical", false, 0.01) // counted once
	s.Classify("CVE-H", "high", false, 0)
	s.Classify("CVE-M", "medium", false, 0) // ignored
	if !reflect.DeepEqual(s.Exploited, []string{"CVE-K"}) || !reflect.DeepEqual(s.Likely, []string{"CVE-E"}) ||
		!reflect.DeepEqual(s.Critical, []string{"CVE-C"}) || !reflect.DeepEqual(s.High, []string{"CVE-H"}) {
		t.Errorf("classified: %+v", s)
	}
}

func TestClassifyTwoSeverities(t *testing.T) {
	// the same CVE on one system, reported critical for one package and high for another: counted once, as critical
	for _, order := range [][]string{{"high", "critical"}, {"critical", "high"}} {
		var s System
		for _, sev := range order {
			s.Classify("CVE-X", sev, false, 0)
		}
		if !reflect.DeepEqual(s.Critical, []string{"CVE-X"}) || len(s.High) != 0 {
			t.Errorf("%v: critical %v, high %v", order, s.Critical, s.High)
		}
	}
}

func TestLinesAddUp(t *testing.T) {
	// fractional raw points (configuration audit) and an overflowing system: the lines still add up exactly
	for _, s := range []System{
		{Host: "a", Agent: "1", AgentStatus: "active", Wazuh: true, High: cves(3), SCA: []SCAPolicy{{Name: "x", Pass: 2, Fail: 1, Score: 67}, {Name: "y", Pass: 1, Fail: 2, Score: 33}}},
		{Host: "b", Agent: "1", AgentStatus: "active", Wazuh: true, Exploited: cves(5), Critical: cves(10), OSEOL: []string{"x"}, ImageExploited: cves(3), Likely: cves(1)},
	} {
		r := Score(s, DefaultWeights())
		if got := sumPoints(r.Deductions); got != float64(100-r.Score) {
			t.Errorf("%s: lines %v, score %d", s.Host, got, r.Score)
		}
	}
}

func TestSmallSharesKept(t *testing.T) {
	// one high CVE among 21 systems is a share of 0.05 points: it rounds to 0 but must still be listed
	var systems []System
	for i := range 21 {
		systems = append(systems, System{Tenant: "t", Host: fmt.Sprintf("h%02d", i), Agent: fmt.Sprint(i), AgentStatus: "active", Wazuh: true})
	}
	systems[0].High = []string{"CVE-1"}
	tn := Aggregate("t", systems, DefaultWeights())
	if d, ok := find(tn.Deductions, CatHigh); !ok || d.Count != 1 {
		t.Fatalf("high finding dropped: %+v", tn.Deductions)
	}
	fws, err := Compliance(tn, Coverage{Wazuh: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range fws[0].Controls {
		if c.ID == "7" && c.Status != StatusFindings {
			t.Errorf("CIS 7 with a high vulnerability: %s", c.Status)
		}
	}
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
		Critical:    cves(3),                                                   // 3 × 4 = 12
		High:        cves(25),                                                  // 25 × 1 = 25 → cap 10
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
	s := System{Host: "bad", Agent: "1", AgentStatus: "active", Wazuh: true, Exploited: cves(5), Critical: cves(10), High: cves(50),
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
	// each category's share: its points over all systems / number of systems (25/3 and 15/3), apportioned in
	// tenths to add up to exactly 100 - 87 = 13
	if d, _ := find(tn.Deductions, CatNoAgent); d.Points != 8.1 || d.Count != 1 {
		t.Errorf("no agent share: %+v", d)
	}
	if d, _ := find(tn.Deductions, CatExploited); d.Points != 4.9 || d.Count != 1 {
		t.Errorf("exploited share: %+v", d)
	}
	if sum := sumPoints(tn.Deductions); sum != 13 {
		t.Errorf("shares add up to %v, want 13", sum)
	}
	if e := Aggregate("empty", nil, w); e.Score != nil || len(e.Deductions) != 0 {
		t.Errorf("tenant without systems: %+v", e)
	}
}

func TestAggregateScalesOverflow(t *testing.T) {
	// a system with more than 100 points of deductions counts them scaled down to 100: the shares still add up
	bad := System{Tenant: "t", Host: "bad", Agent: "1", AgentStatus: "active", Wazuh: true, Exploited: cves(5), Critical: cves(10),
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
		"cis-v8/2":                StatusPartial,    // software inventory yes, end of support and images no data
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
	// a tenant without an active agent: the security module runs, but nothing is known about this tenant
	fws, _ = Compliance(Aggregate("acme", []System{{Tenant: "acme", Host: "web1", Wazuh: true}}, w), Coverage{Wazuh: true, SCA: true, KEV: true, EOL: true})
	for _, f := range fws {
		for _, c := range f.Controls {
			for _, s := range c.Signals {
				switch s.ID {
				case "software", "lifecycle", "vulnerabilities", "exploited", "config_audit", "security_events":
					if s.Status != StatusNoData {
						t.Errorf("%s %s: %s is %s without an agent", f.ID, c.ID, s.ID, s.Status)
					}
				case "security_agents":
					if s.Status != StatusFindings {
						t.Errorf("%s %s: missing agent not reported", f.ID, c.ID)
					}
				}
			}
			// alert handling (CIS 17) relies on Ironwatch's own alerts only
			if c.Status == StatusOK && c.ID != "17" {
				t.Errorf("%s %s: OK without data", f.ID, c.ID)
			}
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
