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
	"slices"
	"sort"
)

// Categories of deductions.
const (
	CatNoAgent           = "no_agent"           // a server without security agent: nothing known about it
	CatAgentInactive     = "agent_inactive"     // the security agent does not report: findings may be outdated
	CatExploited         = "exploited"          // CVEs exploited in the wild (CISA KEV)
	CatLikely            = "likely_exploited"   // CVEs with a high exploit probability (EPSS), not in KEV
	CatCritical          = "critical"           // other critical CVEs
	CatHigh              = "high"               // other high CVEs
	CatImageExploited    = "image_exploited"    // exploited CVEs in images of running containers
	CatImageCritical     = "image_critical"     // other critical CVEs in images of running containers
	CatFirmwareExploited = "firmware_exploited" // exploited CVEs in device firmware
	CatFirmwareCritical  = "firmware_critical"  // other critical CVEs in device firmware
	CatOSEOL             = "os_eol"             // the operating system is out of vendor support
	CatSoftwareEOL       = "software_eol"       // tracked software releases out of vendor support
	CatEOLSoon           = "eol_soon"           // support ends within the warning period
	CatConfig            = "config_audit"       // failed configuration checks (Wazuh SCA, e.g. CIS benchmarks)
	CatEventsCritical    = "events_critical"    // distinct rules with critical security events in the last 24 hours
	CatEventsHigh        = "events_high"        // distinct rules with high security events in the last 24 hours
	CatAlerts            = "unacknowledged"     // open, unacknowledged security alerts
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
		CatNoAgent:           {Per: 25, Cap: 25},
		CatAgentInactive:     {Per: 10, Cap: 10},
		CatExploited:         {Per: 15, Cap: 45},
		CatLikely:            {Per: 3, Cap: 15},
		CatCritical:          {Per: 4, Cap: 20},
		CatHigh:              {Per: 1, Cap: 10},
		CatImageExploited:    {Per: 10, Cap: 30},
		CatImageCritical:     {Per: 2, Cap: 10},
		CatFirmwareExploited: {Per: 10, Cap: 30},
		CatFirmwareCritical:  {Per: 2, Cap: 10},
		CatOSEOL:             {Per: 20, Cap: 20},
		CatSoftwareEOL:       {Per: 5, Cap: 15},
		CatEOLSoon:           {Per: 2, Cap: 4},
		CatConfig:            {Per: 0.3, Cap: 30},
		CatEventsCritical:    {Per: 8, Cap: 16},
		CatEventsHigh:        {Per: 3, Cap: 9},
		CatAlerts:            {Per: 2, Cap: 10},
	}
}

// Order is the display order of categories with equal points.
var Order = []string{CatNoAgent, CatAgentInactive, CatExploited, CatImageExploited, CatFirmwareExploited, CatLikely, CatCritical,
	CatImageCritical, CatFirmwareCritical, CatHigh,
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

	// Vulnerabilities of the system's packages as distinct CVE IDs. Each CVE belongs to one category only – the
	// first that applies of exploited, likely exploited, critical, high (see Classify).
	Exploited []string `json:"-"`
	Likely    []string `json:"-"`
	Critical  []string `json:"-"`
	High      []string `json:"-"`
	// Vulnerabilities of images used by running containers: exploited, or else critical.
	ImageExploited []string `json:"-"`
	ImageCritical  []string `json:"-"`
	// Vulnerabilities of the device's firmware (certain findings only): exploited, or else critical.
	FirmwareExploited []string    `json:"-"`
	FirmwareCritical  []string    `json:"-"`
	OSEOL             []string    `json:"-"`
	SoftwareEOL       []string    `json:"-"`
	EOLSoon           []string    `json:"-"`
	SCA               []SCAPolicy `json:"sca,omitempty"`
	EventsCritical    []string    `json:"-"`
	EventsHigh        []string    `json:"-"`
	Alerts            []Alert     `json:"-"`
}

// Classify sorts a CVE into the system's first category that applies: exploited (kev), likely exploited
// (EPSS at least EPSSThreshold), critical, high; other CVEs are ignored. Each CVE is counted once: classified again
// (e.g. reported with two severities for different packages), it stays in or moves to the higher category.
func (s *System) Classify(cve, severity string, kev bool, epss float64) {
	lists := []*[]string{&s.Exploited, &s.Likely, &s.Critical, &s.High} // highest first
	rank := -1
	switch {
	case kev:
		rank = 0
	case epss >= EPSSThreshold:
		rank = 1
	case severity == "critical":
		rank = 2
	case severity == "high":
		rank = 3
	default:
		return
	}
	for i, l := range lists {
		if j := slices.Index(*l, cve); j >= 0 {
			if i <= rank {
				return // already counted as high or higher
			}
			*l = slices.Delete(*l, j, j+1)
			break
		}
	}
	*lists[rank] = append(*lists[rank], cve)
}

// Deduction is what one category takes off a score.
type Deduction struct {
	Category string `json:"category"`
	// Points in tenths: the points of all deductions of a score add up to exactly 100 minus the score (apportion).
	Points float64  `json:"points"`
	Count  int      `json:"count"`           // number of findings (systems for tenant totals of no_agent/agent_inactive)
	Capped bool     `json:"capped"`          // the category reached its cap
	Items  []string `json:"items,omitempty"` // up to MaxItems examples
	Link   string   `json:"link,omitempty"`  // where the findings are listed in the web UI (set by the API)
}

// MaxItems is the number of examples a deduction lists.
const MaxItems = 10

// Result is the score of one system.
type Result struct {
	System
	Score      int         `json:"score"`
	Deductions []Deduction `json:"deductions"`
	raw        float64     // sum of the deductions before apportioning (may exceed 100)
	rawPoints  map[string]float64
}

// Score computes the score of one system.
func Score(s System, w Weights) Result {
	var ds []Deduction
	var raw []float64
	add := func(cat string, count int, points float64, items []string) {
		if count <= 0 {
			return
		}
		wt := w[cat]
		d := Deduction{Category: cat, Count: count, Items: examples(items)}
		if wt.Cap > 0 && points >= wt.Cap {
			points, d.Capped = wt.Cap, true
		}
		ds = append(ds, d)
		raw = append(raw, math.Max(0, points))
	}
	per := func(cat string, items []string) { add(cat, len(items), w[cat].Per*float64(len(items)), items) }
	if s.Agent == "" {
		if s.Wazuh {
			add(CatNoAgent, 1, w[CatNoAgent].Per, nil)
		}
	} else if s.AgentStatus != "" && s.AgentStatus != "active" {
		add(CatAgentInactive, 1, w[CatAgentInactive].Per, []string{s.AgentStatus})
	}
	per(CatExploited, s.Exploited)
	per(CatLikely, s.Likely)
	per(CatCritical, s.Critical)
	per(CatHigh, s.High)
	per(CatImageExploited, s.ImageExploited)
	per(CatImageCritical, s.ImageCritical)
	per(CatFirmwareExploited, s.FirmwareExploited)
	per(CatFirmwareCritical, s.FirmwareCritical)
	per(CatOSEOL, s.OSEOL)
	per(CatSoftwareEOL, s.SoftwareEOL)
	per(CatEOLSoon, s.EOLSoon)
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
		add(CatConfig, failed, w[CatConfig].Per*gap, names)
	}
	per(CatEventsCritical, s.EventsCritical)
	per(CatEventsHigh, s.EventsHigh)
	alerts := make([]string, 0, len(s.Alerts))
	for _, a := range s.Alerts {
		alerts = append(alerts, a.Subject)
	}
	per(CatAlerts, alerts)

	total := 0.0
	rawPoints := map[string]float64{}
	for i, p := range raw {
		total += p
		rawPoints[ds[i].Category] = p
	}
	score := int(math.Round(math.Max(0, 100-total)))
	apportion(ds, raw, float64(100-score))
	sortDeductions(ds)
	if ds == nil {
		ds = []Deduction{}
	}
	return Result{System: s, Score: score, Deductions: ds, raw: total, rawPoints: rawPoints}
}

// apportion sets the deductions' points so that they add up to exactly target, in tenths of a point and in
// proportion to their raw points; the tenths left over by rounding down go to the largest remainders (ties: the
// earlier deduction). Raw points above 100 are thereby scaled down to the 100 points a score can lose.
func apportion(ds []Deduction, raw []float64, target float64) {
	total := 0.0
	for _, r := range raw {
		total += r
	}
	tenths := int(math.Round(target * 10))
	units := make([]int, len(ds))
	if total > 0 && tenths > 0 {
		rem := make([]float64, len(ds))
		left := tenths
		for i, r := range raw {
			exact := r / total * float64(tenths)
			units[i] = int(math.Floor(exact))
			rem[i] = exact - float64(units[i])
			left -= units[i]
		}
		idx := make([]int, len(ds))
		for i := range idx {
			idx[i] = i
		}
		sort.SliceStable(idx, func(a, b int) bool { return rem[idx[a]] > rem[idx[b]] })
		for k := 0; k < left && k < len(idx); k++ {
			units[idx[k]]++
		}
	}
	for i := range ds {
		ds[i].Points = float64(units[i]) / 10
	}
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
// 100 points counts them scaled down to 100), apportioned so that 100 minus their sum is exactly the score. Every
// category with findings is listed, even when its share rounds to 0.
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
	share := map[string]float64{}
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
			share[d.Category] += r.rawPoints[d.Category] * scale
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
		var raw []float64
		for _, cat := range Order {
			if d := byCat[cat]; d != nil && d.Count > 0 {
				t.Deductions = append(t.Deductions, *d)
				raw = append(raw, share[cat]/float64(n))
			}
		}
		apportion(t.Deductions, raw, float64(100-score))
		sortDeductions(t.Deductions)
	}
	return t
}
