// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

// Package posture computes the security score of systems and tenants from findings Ironwatch already has
// (vulnerabilities, exploited CVEs, end of support, configuration audits, security events, open alerts, missing
// agents) and maps them to security frameworks (controls.yaml).
//
// The score is deliberately simple and transparent: every system starts at 100 points; each kind of finding
// (category) deducts a fixed number of points per finding, up to a cap per category; the score is 100 minus all
// deductions, at least 0. A tenant's score is the mean of its systems' scores. The calculation is a pure
// function of its input – the same findings always give the same score – and every deduction lists its reason.
package posture

import (
	"math"
	"sort"
)

// Categories of deductions.
const (
	CatNoAgent        = "no_agent"         // a server without security agent: nothing known about it
	CatAgentInactive  = "agent_inactive"   // the security agent does not report: findings may be outdated
	CatExploited      = "exploited"        // vulnerabilities exploited in the wild (CISA KEV)
	CatCritical       = "critical"         // critical vulnerability findings
	CatHigh           = "high"             // high vulnerability findings
	CatLikely         = "likely_exploited" // critical/high CVEs with a high exploit probability (EPSS), not in KEV
	CatImageExploited = "image_exploited"  // exploited CVEs in images of running containers
	CatImageCritical  = "image_critical"   // critical CVEs in images of running containers
	CatOSEOL          = "os_eol"           // the operating system is out of vendor support
	CatSoftwareEOL    = "software_eol"     // tracked software releases out of vendor support
	CatEOLSoon        = "eol_soon"         // support ends within the warning period
	CatConfig         = "config_audit"     // failed configuration checks (Wazuh SCA, e.g. CIS benchmarks)
	CatEventsCritical = "events_critical"  // distinct rules with critical security events in the last 24 hours
	CatEventsHigh     = "events_high"      // distinct rules with high security events in the last 24 hours
	CatAlerts         = "unacknowledged"   // open, unacknowledged security alerts
)

// Weight is the deduction of one category: Per points for each finding, at most Cap points per system.
type Weight struct {
	Per float64 `json:"per"`
	Cap float64 `json:"cap"`
}

// Weights maps categories to their weights.
type Weights map[string]Weight

// EPSSThreshold: a CVE counts as likely to be exploited from this EPSS probability (10 % in 30 days).
const EPSSThreshold = 0.1

// DefaultWeights are the documented defaults (docs: "Security score"). The configuration audit deducts Per points
// for each percentage point the system's average SCA score is below 100.
func DefaultWeights() Weights {
	return Weights{
		CatNoAgent:        {Per: 25, Cap: 25},
		CatAgentInactive:  {Per: 10, Cap: 10},
		CatExploited:      {Per: 15, Cap: 45},
		CatCritical:       {Per: 4, Cap: 20},
		CatHigh:           {Per: 1, Cap: 10},
		CatLikely:         {Per: 3, Cap: 15},
		CatImageExploited: {Per: 10, Cap: 30},
		CatImageCritical:  {Per: 2, Cap: 10},
		CatOSEOL:          {Per: 20, Cap: 20},
		CatSoftwareEOL:    {Per: 5, Cap: 15},
		CatEOLSoon:        {Per: 2, Cap: 4},
		CatConfig:         {Per: 0.3, Cap: 30},
		CatEventsCritical: {Per: 8, Cap: 16},
		CatEventsHigh:     {Per: 3, Cap: 9},
		CatAlerts:         {Per: 2, Cap: 10},
	}
}

// Order is the display order of categories with equal points.
var Order = []string{CatNoAgent, CatAgentInactive, CatExploited, CatImageExploited, CatCritical, CatImageCritical, CatLikely, CatHigh,
	CatOSEOL, CatSoftwareEOL, CatEOLSoon, CatConfig, CatEventsCritical, CatEventsHigh, CatAlerts}

// SCAPolicy is the result of one configuration audit policy on a system.
type SCAPolicy struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Pass  int    `json:"pass"`
	Fail  int    `json:"fail"`
	Score int    `json:"score"` // percent of passed checks (Wazuh)
}

// Alert is an open security alert of a system.
type Alert struct {
	ID      int64  `json:"id"`
	Kind    string `json:"kind"`
	Subject string `json:"subject"`
}

// System holds the findings of one system. Slices list the findings (CVE IDs, product names, rule names); only
// their number counts for the score.
type System struct {
	Tenant string `json:"tenant"`
	Host   string `json:"host"`
	HostID int64  `json:"hostId,omitempty"`
	// Agent is the ID of the system's security agent ("" = none); AgentStatus its Wazuh status.
	Agent       string `json:"agentId,omitempty"`
	AgentStatus string `json:"agentStatus,omitempty"`
	// Wazuh is true when the security module runs: only then is a missing agent a finding.
	Wazuh bool `json:"-"`

	Exploited      []string    `json:"-"`
	Critical       int         `json:"-"` // findings (CVE and package), as Wazuh counts them
	High           int         `json:"-"`
	Likely         []string    `json:"-"`
	ImageExploited []string    `json:"-"`
	ImageCritical  []string    `json:"-"`
	OSEOL          []string    `json:"-"`
	SoftwareEOL    []string    `json:"-"`
	EOLSoon        []string    `json:"-"`
	SCA            []SCAPolicy `json:"sca,omitempty"`
	EventsCritical []string    `json:"-"`
	EventsHigh     []string    `json:"-"`
	Alerts         []Alert     `json:"-"`
}

// Deduction is what one category takes off a score.
type Deduction struct {
	Category string   `json:"category"`
	Points   float64  `json:"points"`          // rounded to one decimal
	Count    int      `json:"count"`           // number of findings (systems for tenant totals of no_agent/agent_inactive)
	Capped   bool     `json:"capped"`          // the category reached its cap
	Items    []string `json:"items,omitempty"` // up to MaxItems examples
	Link     string   `json:"link,omitempty"`  // where the findings are listed in the web UI (set by the API)
}

// MaxItems is the number of examples a deduction lists.
const MaxItems = 10

// Result is the score of one system.
type Result struct {
	System
	Score      int         `json:"score"`
	Deductions []Deduction `json:"deductions"`
	raw        float64     // sum of the deductions (may exceed 100)
}

// Score computes the score of one system.
func Score(s System, w Weights) Result {
	var ds []Deduction
	add := func(cat string, count int, items []string) {
		if count <= 0 {
			return
		}
		wt := w[cat]
		p := wt.Per * float64(count)
		d := Deduction{Category: cat, Count: count}
		if wt.Cap > 0 && p >= wt.Cap {
			p, d.Capped = wt.Cap, true
		}
		if p <= 0 {
			return
		}
		d.Points = p
		d.Items = examples(items)
		ds = append(ds, d)
	}
	if s.Agent == "" {
		if s.Wazuh {
			add(CatNoAgent, 1, nil)
		}
	} else if s.AgentStatus != "" && s.AgentStatus != "active" {
		add(CatAgentInactive, 1, []string{s.AgentStatus})
	}
	add(CatExploited, len(s.Exploited), s.Exploited)
	add(CatCritical, s.Critical, nil)
	add(CatHigh, s.High, nil)
	add(CatLikely, len(s.Likely), s.Likely)
	add(CatImageExploited, len(s.ImageExploited), s.ImageExploited)
	add(CatImageCritical, len(s.ImageCritical), s.ImageCritical)
	add(CatOSEOL, len(s.OSEOL), s.OSEOL)
	add(CatSoftwareEOL, len(s.SoftwareEOL), s.SoftwareEOL)
	add(CatEOLSoon, len(s.EOLSoon), s.EOLSoon)
	if len(s.SCA) > 0 {
		sum, failed := 0, 0
		names := make([]string, 0, len(s.SCA))
		for _, p := range s.SCA {
			sum += p.Score
			failed += p.Fail
			names = append(names, p.Name)
		}
		// points per percentage point below 100, of the average over the policies
		gap := 100 - float64(sum)/float64(len(s.SCA))
		wt := w[CatConfig]
		if p := wt.Per * gap; p > 0 && failed > 0 {
			d := Deduction{Category: CatConfig, Count: failed, Points: p, Items: examples(names)}
			if wt.Cap > 0 && p >= wt.Cap {
				d.Points, d.Capped = wt.Cap, true
			}
			ds = append(ds, d)
		}
	}
	add(CatEventsCritical, len(s.EventsCritical), s.EventsCritical)
	add(CatEventsHigh, len(s.EventsHigh), s.EventsHigh)
	alerts := make([]string, 0, len(s.Alerts))
	for _, a := range s.Alerts {
		alerts = append(alerts, a.Subject)
	}
	add(CatAlerts, len(s.Alerts), alerts)

	raw := 0.0
	for i := range ds {
		raw += ds[i].Points
		ds[i].Points = round1(ds[i].Points)
	}
	sortDeductions(ds)
	if ds == nil {
		ds = []Deduction{}
	}
	return Result{System: s, Score: int(math.Round(math.Max(0, 100-raw))), Deductions: ds, raw: raw}
}

func examples(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	out := append([]string(nil), items...)
	sort.Strings(out)
	if len(out) > MaxItems {
		out = out[:MaxItems]
	}
	return out
}

func round1(f float64) float64 { return math.Round(f*10) / 10 }

func rank(cat string) int {
	for i, c := range Order {
		if c == cat {
			return i
		}
	}
	return len(Order)
}

func sortDeductions(ds []Deduction) {
	sort.SliceStable(ds, func(i, j int) bool {
		if ds[i].Points != ds[j].Points {
			return ds[i].Points > ds[j].Points
		}
		return rank(ds[i].Category) < rank(ds[j].Category)
	})
}

// Tenant is the score of a tenant: the mean of its systems' scores. Deductions are the categories' shares of it:
// the points a category takes off all systems divided by the number of systems (a system whose deductions exceed
// 100 points counts them scaled down to 100), so 100 minus their sum is the score.
type Tenant struct {
	Tenant     string      `json:"tenant"`
	Score      *int        `json:"score"` // nil without systems
	Systems    []Result    `json:"systems"`
	Deductions []Deduction `json:"deductions"`
}

// Aggregate scores the systems of one tenant (sorted: lowest score first).
func Aggregate(tenant string, systems []System, w Weights) Tenant {
	t := Tenant{Tenant: tenant, Systems: make([]Result, 0, len(systems)), Deductions: []Deduction{}}
	byCat := map[string]*Deduction{}
	sum := 0.0
	for _, s := range systems {
		r := Score(s, w)
		t.Systems = append(t.Systems, r)
		sum += math.Max(0, 100-r.raw)
		scale := 1.0
		if r.raw > 100 {
			scale = 100 / r.raw
		}
		for _, d := range r.Deductions {
			a := byCat[d.Category]
			if a == nil {
				a = &Deduction{Category: d.Category}
				byCat[d.Category] = a
			}
			a.Points += d.Points * scale
			switch d.Category {
			case CatNoAgent, CatAgentInactive:
				a.Count++ // systems
			default:
				a.Count += d.Count
			}
		}
	}
	sort.SliceStable(t.Systems, func(i, j int) bool {
		a, b := t.Systems[i], t.Systems[j]
		if a.Score != b.Score {
			return a.Score < b.Score
		}
		return a.Host < b.Host
	})
	if n := len(systems); n > 0 {
		score := int(math.Round(sum / float64(n)))
		t.Score = &score
		for _, d := range byCat {
			d.Points = round1(d.Points / float64(n))
			if d.Points > 0 {
				t.Deductions = append(t.Deductions, *d)
			}
		}
		sortDeductions(t.Deductions)
	}
	return t
}
