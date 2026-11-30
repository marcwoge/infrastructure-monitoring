// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

// Package firmware matches the firmware inventory of devices (reported by extension packages, see
// extensions.Inventory) against the vulnerabilities the NVD lists for their products.
//
// Items are mapped to NVD products (CPE without version) by their package or by a curated mapping (cpemap.yaml);
// the product's CVEs are downloaded from the NVD API, cached in the database and refreshed daily, and the reported
// version is compared with the affected version ranges locally. Only product names are sent to the NVD. What cannot
// be matched or compared is reported as "not assessed" – never as free of vulnerabilities.
package firmware

import (
	"context"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"ironwatch/internal/store"
)

// Timing of the matcher.
const (
	runEvery     = time.Hour
	refreshAfter = 24 * time.Hour // product data older than this is downloaded again
	retryAfter   = time.Hour      // after a failed download
	inventoryAge = 7 * 24 * time.Hour
	productAge   = 30 * 24 * time.Hour // products no item needed for this long are removed from the cache
	maxFetches   = 60                  // downloads per run (the rest follows in the next run)
	staleAfter   = 3 * refreshAfter    // older product data is marked as outdated
)

// Store is what the matcher needs from the database.
type Store interface {
	ListInventory(ctx context.Context, q store.InventoryQuery) ([]store.InventoryRecord, error)
	PurgeInventory(ctx context.Context, before time.Time) (int64, error)
	SaveFirmwareAssessment(ctx context.Context, id int64, version string, a store.FirmwareAssessment, at time.Time) (bool, error)
	WantNVDProducts(ctx context.Context, cpes []string, now time.Time) error
	NVDProducts(ctx context.Context, withData bool) ([]store.NVDProduct, error)
	SaveNVDProduct(ctx context.Context, cpe string, data []byte, known bool, fetchErr string, at time.Time) error
	PurgeNVDProducts(ctx context.Context, before time.Time) error
}

// Status reports the state of the matching (settings page, security page).
type Status struct {
	Enabled  bool      `json:"enabled"`
	APIKey   bool      `json:"apiKey"`   // an NVD API key is configured
	Products int       `json:"products"` // NVD products needed by the inventory
	Loaded   int       `json:"loaded"`   // of which data is cached
	Failed   int       `json:"failed"`   // of which the last download failed
	Stale    int       `json:"stale"`    // of which the data is outdated (older than 3 days)
	Items    int       `json:"items"`    // inventory items
	LastRun  time.Time `json:"lastRun,omitzero"`
	Error    string    `json:"error,omitempty"`
}

// Matcher runs the matching periodically.
type Matcher struct {
	St      Store
	NVD     *NVD
	Mapping *Mapping
	Log     *slog.Logger

	kick    chan struct{}
	mu      sync.Mutex
	enabled bool
	status  Status
	now     func() time.Time
}

// NewMatcher creates a matcher with the built-in mapping (enabled).
func NewMatcher(st Store, nvd *NVD, log *slog.Logger) *Matcher {
	return &Matcher{St: st, NVD: nvd, Mapping: Builtin(), Log: log, kick: make(chan struct{}, 1), enabled: true}
}

// SetEnabled switches the NVD matching on or off (the inventory is collected either way).
func (m *Matcher) SetEnabled(on bool) {
	if m == nil {
		return
	}
	m.mu.Lock()
	changed := m.enabled != on
	m.enabled = on
	m.mu.Unlock()
	if changed {
		m.Kick()
	}
}

// Enabled reports whether matching is on.
func (m *Matcher) Enabled() bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.enabled
}

// Kick asks for a run soon (an inventory changed, the setting changed).
func (m *Matcher) Kick() {
	if m == nil || m.kick == nil {
		return
	}
	select {
	case m.kick <- struct{}{}:
	default:
	}
}

// Status reports the last run.
func (m *Matcher) Status() Status {
	if m == nil {
		return Status{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.status
	st.Enabled = m.enabled
	st.APIKey = m.NVD != nil && m.NVD.APIKey != ""
	return st
}

func (m *Matcher) clock() time.Time {
	if m.now != nil {
		return m.now()
	}
	return time.Now()
}

// Run matches shortly after the start, then hourly and a minute after each kick, until ctx ends.
func (m *Matcher) Run(ctx context.Context) {
	wait := time.Minute
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		case <-m.kick:
			// collect the changes of the next polls too
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Minute):
			}
		}
		wait = runEvery
		if err := m.RunOnce(ctx); err != nil && ctx.Err() == nil {
			m.Log.Warn("firmware matching failed", "err", err)
		}
	}
}

// RunOnce removes stale inventory, downloads missing or old product data and assesses every item.
func (m *Matcher) RunOnce(ctx context.Context) error {
	now := m.clock()
	if _, err := m.St.PurgeInventory(ctx, now.Add(-inventoryAge)); err != nil {
		return m.fail(err)
	}
	items, err := m.St.ListInventory(ctx, store.InventoryQuery{})
	if err != nil {
		return m.fail(err)
	}
	enabled := m.Enabled()
	res := make([]Resolution, len(items))
	need := map[string]bool{}
	for i, it := range items {
		res[i] = m.Mapping.Resolve(it.Extension, it.InventoryItem)
		if enabled && res[i].Version != "" && Comparable(res[i].Version) {
			for _, c := range res[i].CPEs {
				need[c] = true
			}
		}
	}
	cpes := make([]string, 0, len(need))
	for c := range need {
		cpes = append(cpes, c)
	}
	sort.Strings(cpes)
	products := map[string]*Product{}
	failed := map[string]bool{}
	stale := map[string]bool{}
	if enabled {
		if err := m.St.WantNVDProducts(ctx, cpes, now); err != nil {
			return m.fail(err)
		}
		if err := m.St.PurgeNVDProducts(ctx, now.Add(-productAge)); err != nil {
			return m.fail(err)
		}
		if err := m.refresh(ctx, need, now); err != nil {
			return m.fail(err)
		}
		cached, err := m.St.NVDProducts(ctx, true)
		if err != nil {
			return m.fail(err)
		}
		for _, p := range cached {
			if !need[p.CPE] {
				continue
			}
			if p.Error != "" {
				failed[p.CPE] = true
			}
			if p.Data == nil {
				continue
			}
			prod, err := DecodeProduct(p.Data)
			if err != nil {
				m.Log.Warn("cached NVD data unreadable", "cpe", p.CPE, "err", err)
				continue
			}
			// a product the NVD once answered with results stays known even if it answers with none later
			prod.Known = prod.Known || p.Seen
			products[p.CPE] = prod
			if p.FetchedAt != nil && now.Sub(*p.FetchedAt) > staleAfter {
				stale[p.CPE] = true
			}
		}
	}
	for i, it := range items {
		a := Assess(res[i], products, enabled)
		for _, c := range a.CPEs {
			a.Stale = a.Stale || stale[c]
		}
		if _, err := m.St.SaveFirmwareAssessment(ctx, it.ID, it.Version, store.FirmwareAssessment{Status: a.Status,
			MatchedCPE: strings.Join(a.CPEs, " "), MatchVersion: res[i].Version, Incomplete: a.Incomplete, Stale: a.Stale,
			Vulns: a.Vulns}, now); err != nil {
			return m.fail(err)
		}
	}
	nFailed := 0
	for c := range failed {
		if products[c] == nil {
			nFailed++
		}
	}
	m.mu.Lock()
	m.status = Status{Products: len(need), Loaded: len(products), Failed: nFailed, Stale: len(stale), Items: len(items), LastRun: now}
	m.mu.Unlock()
	return nil
}

func (m *Matcher) fail(err error) error {
	m.mu.Lock()
	m.status.Error = err.Error()
	m.mu.Unlock()
	return err
}

// refresh downloads the products without data or with old data, one after the other at the NVD's rate.
func (m *Matcher) refresh(ctx context.Context, need map[string]bool, now time.Time) error {
	if m.NVD == nil {
		return nil
	}
	cached, err := m.St.NVDProducts(ctx, false)
	if err != nil {
		return err
	}
	fetched := 0
	for _, p := range cached {
		if !need[p.CPE] || fetched >= maxFetches {
			continue
		}
		fresh := p.FetchedAt != nil && now.Sub(*p.FetchedAt) < refreshAfter
		retrying := p.ErrorAt != nil && now.Sub(*p.ErrorAt) < retryAfter
		if fresh || retrying {
			continue
		}
		fetched++
		prod, err := m.NVD.Fetch(ctx, p.CPE)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			m.Log.Warn("NVD download failed", "cpe", p.CPE, "err", err)
			if err := m.St.SaveNVDProduct(ctx, p.CPE, nil, false, err.Error(), m.clock()); err != nil {
				return err
			}
			continue
		}
		data, err := prod.Encode()
		if err != nil {
			return err
		}
		if err := m.St.SaveNVDProduct(ctx, p.CPE, data, prod.Known, "", m.clock()); err != nil {
			return err
		}
	}
	return nil
}

// Assessment is the outcome for one inventory item.
type Assessment struct {
	Status     string
	CPEs       []string
	Incomplete bool
	Stale      bool // the NVD data of a product is older than staleAfter (downloads keep failing)
	Vulns      []store.FirmwareVuln
}

// Assess compares an item with the data of its products. Without data for one of its products the item is
// "unavailable": a partial answer would look like "fewer vulnerabilities" rather than "not known". Products the NVD
// does not know (no CVE at all) are left out; if none of the item's products is known it is "unknown product".
func Assess(r Resolution, products map[string]*Product, enabled bool) Assessment {
	switch {
	case !enabled:
		return Assessment{Status: store.FirmwareDisabled}
	case len(r.CPEs) == 0:
		return Assessment{Status: store.FirmwareNoCPE}
	case r.Version == "" || !Comparable(r.Version):
		return Assessment{Status: store.FirmwareUnparsed, CPEs: r.CPEs}
	}
	a := Assessment{Status: store.FirmwareAssessed, CPEs: r.CPEs, Vulns: []store.FirmwareVuln{}}
	seen := map[string]int{}
	known := 0
	for _, c := range r.CPEs {
		p := products[c]
		if p == nil {
			return Assessment{Status: store.FirmwareUnavailable, CPEs: r.CPEs}
		}
		if !p.Known {
			continue
		}
		known++
		for _, cve := range p.CVEs {
			m := Affected(cve.Ranges, r)
			if !m.OK {
				a.Incomplete = true
			}
			if !m.Hit && !m.Possible {
				continue
			}
			if i, dup := seen[cve.ID]; dup {
				// the same CVE through another product name: certain wins over possible
				if m.Hit && a.Vulns[i].Possible {
					a.Vulns[i].Possible, a.Vulns[i].Fixed = false, m.Fixed
				}
				continue
			}
			seen[cve.ID] = len(a.Vulns)
			a.Vulns = append(a.Vulns, store.FirmwareVuln{CVE: cve.ID, Severity: cve.Severity, Score: cve.Score, Fixed: m.Fixed,
				Title: cve.Title, Published: cve.Published, Source: "nvd", Possible: !m.Hit})
		}
	}
	if known == 0 {
		return Assessment{Status: store.FirmwareUnknownProduct, CPEs: r.CPEs}
	}
	return a
}

// Match is the outcome of comparing an item with the entries of one CVE.
type Match struct {
	Hit      bool   // the version is affected
	Possible bool   // the version is affected if a condition holds that cannot be checked (hardware model, other product)
	Fixed    string // the first version without the vulnerability, if the NVD names one (versionEndExcluding)
	OK       bool   // false: some entry could not be compared with the version
}

// Affected compares the resolved version (and model) of an item with the entries of one CVE.
func Affected(ranges []Range, r Resolution) Match {
	m := Match{OK: true}
	for _, rg := range ranges {
		in, comparable := inRange(rg, r)
		if !comparable {
			m.OK = false
			continue
		}
		if !in {
			continue
		}
		cond := condition(rg, r.Model)
		if cond == condNo {
			continue
		}
		fixed := unescape(rg.EndExcl)
		if cond == condYes {
			if !m.Hit || (fixed != "" && (m.Fixed == "" || less(fixed, m.Fixed))) {
				m.Fixed = fixed
			}
			m.Hit = true
			continue
		}
		if !m.Hit && !m.Possible {
			m.Fixed = fixed
		}
		m.Possible = true
	}
	if m.Hit {
		m.Possible = false
	}
	return m
}

const (
	condYes = iota
	condNo
	condMaybe
)

// condition checks the other parts of an AND configuration against the item's hardware model. A match of the model
// with a listed hardware product counts as affected. A model named like the listed ones (same family, e.g.
// fritz!box_7590 against fritz!box_7490) but not among them is not affected; an unknown model or one that cannot be
// mapped is "possibly affected" – never silently dropped.
func condition(rg Range, model string) int {
	if len(rg.Hardware) == 0 && !rg.Other {
		return condYes
	}
	if rg.Other || model == "" {
		return condMaybe
	}
	norm := normalizeModel(model)
	sameFamily := false
	for _, hw := range rg.Hardware {
		product := strings.TrimSuffix(hw[strings.IndexByte(hw, ':')+1:], "_firmware")
		if product == norm {
			return condYes
		}
		if f := family(product); f != "" && f == family(norm) {
			sameFamily = true
		}
	}
	if sameFamily {
		return condNo
	}
	return condMaybe
}

// family is a hardware product name up to its last underscore ("fritz!box_7490" → "fritz!box_"; "" without one).
func family(product string) string {
	if i := strings.LastIndexByte(product, '_'); i > 0 {
		return product[:i+1]
	}
	return ""
}

// normalizeModel writes a model name as the NVD writes hardware products: lower case, spaces as underscores
// ("FRITZ!Box 7490" → "fritz!box_7490").
func normalizeModel(model string) string {
	return strings.Join(strings.Fields(strings.ToLower(model)), "_")
}

func less(a, b string) bool {
	c, ok := Compare(a, b)
	return ok && c < 0
}

// inRange checks the version part of one cpeMatch entry.
func inRange(rg Range, r Resolution) (in, ok bool) {
	version := r.Version
	switch rg.Version {
	case "-", "":
		return false, true // no version applies (e.g. a product without versions): says nothing about this one
	case "*":
	default:
		exact := unescape(rg.Version)
		switch rg.Update {
		case "*":
			// any update of this version: compare without the item's update (DSM 7.2.1-69057-5 → 7.2.1-69057)
			base := r.Base
			if base == "" {
				base = version
			}
			c1, ok1 := Compare(base, exact)
			c2, ok2 := Compare(version, exact)
			return (ok1 && c1 == 0) || (ok2 && c2 == 0), ok1 || ok2
		case "":
		default:
			exact += " " + unescape(rg.Update)
		}
		c, ok := Compare(version, exact)
		return ok && c == 0, ok
	}
	// a bound that rules the version out decides, even if another one cannot be compared
	comparable := true
	for _, b := range []struct {
		bound string
		want  func(int) bool
	}{
		{rg.StartIncl, func(c int) bool { return c >= 0 }},
		{rg.StartExcl, func(c int) bool { return c > 0 }},
		{rg.EndIncl, func(c int) bool { return c <= 0 }},
		{rg.EndExcl, func(c int) bool { return c < 0 }},
	} {
		if b.bound == "" {
			continue
		}
		c, ok := Compare(version, unescape(b.bound))
		if !ok {
			comparable = false
			continue
		}
		if !b.want(c) {
			return false, true
		}
	}
	if !comparable {
		return false, false
	}
	// "*" without any bound: all versions
	return true, true
}
