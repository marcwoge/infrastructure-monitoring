// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

import (
	"context"
	"crypto/sha256"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"ironwatch/internal/store"
)

// Inventory describes what a device runs: one entry per info metric the package collects (e.g. apc_ups_info with
// the labels model, serial and firmware). Each sample of the metric in a poll becomes one inventory item of the
// instance – a package that polls a controller (UniFi console) gets one item per managed device, with Component
// telling them apart. The fields are templates: {label} is replaced with the label of the sample, everything else is
// kept as written (vendor: APC, product: "{model}").
//
// The security module matches the items against vulnerability data (NVD): through CPE when the package names it
// (cpe:2.3:o:vendor:product, the version comes from Version), otherwise through Ironwatch's curated vendor/product
// mapping. Items without a match are shown as "not assessed", never as free of vulnerabilities.
type Inventory struct {
	Metric string `json:"metric"`
	// Where keeps only samples whose labels match these regular expressions (full match), e.g. {type: BMC}.
	Where map[string]string `json:"where,omitempty"`
	// Kind is what the version belongs to: firmware (default), os, bios, bmc or software.
	Kind      string `json:"kind,omitempty"`
	Component string `json:"component,omitempty"` // tells several items of one instance apart ("" = the device itself)
	Vendor    string `json:"vendor,omitempty"`
	Product   string `json:"product,omitempty"` // the firmware or software product, e.g. FRITZ!OS, DSM
	Model     string `json:"model,omitempty"`   // the hardware model
	Version   string `json:"version"`
	// VersionPattern takes only the part of the version the regular expression matches (its group "version" if it
	// has one), e.g. the release out of a whole sysDescr; samples where it does not match are skipped.
	VersionPattern string `json:"versionPattern,omitempty"`
	Serial         string `json:"serial,omitempty"`
	Hardware       string `json:"hardware,omitempty"` // hardware revision
	// CPE names the product in the NVD (cpe:2.3:<part>:<vendor>:<product>, without version); a template too.
	CPE string `json:"cpe,omitempty"`
}

// Inventory kinds.
var inventoryKinds = map[string]bool{"firmware": true, "os": true, "bios": true, "bmc": true, "software": true}

// inventoryField is {label} in an inventory template.
var inventoryField = regexp.MustCompile(`\{([a-zA-Z_][a-zA-Z0-9_]*)\}`)

// cpePrefix is cpe:2.3:<part>:<vendor>:<product> (characters as in the CPE 2.3 formatted string, escapes allowed).
var cpePrefix = regexp.MustCompile(`^cpe:2\.3:[aoh]:[A-Za-z0-9._\-~%\\!]+:[A-Za-z0-9._\-~%\\!]+$`)

// maxInventoryItems limits the items one instance can report (a controller with many devices).
const maxInventoryItems = 2000

// validateInventory checks device.inventory.
func validateInventory(d *Device, fail func(string, ...any)) {
	if len(d.Inventory) > 20 {
		fail("device.inventory: at most 20 entries")
	}
	for i := range d.Inventory {
		in := &d.Inventory[i]
		p := fmt.Sprintf("device.inventory[%d]", i)
		if !metricPattern.MatchString(in.Metric) {
			fail("%s.metric: name of a metric of the package", p)
		}
		if strings.TrimSpace(in.Version) == "" {
			fail("%s.version: required, e.g. \"{firmware}\"", p)
		}
		if in.Kind == "" {
			in.Kind = "firmware"
		}
		if !inventoryKinds[in.Kind] {
			fail("%s.kind: firmware, os, bios, bmc or software", p)
		}
		if in.VersionPattern != "" {
			if _, err := regexp.Compile(in.VersionPattern); err != nil || len(in.VersionPattern) > 200 {
				fail("%s.versionPattern: regular expression", p)
			}
		}
		for k, re := range in.Where {
			if _, err := regexp.Compile(`^(?:` + re + `)$`); err != nil || !labelNamePattern.MatchString(k) {
				fail("%s.where.%s: label name and regular expression", p, k)
			}
		}
		for name, tpl := range map[string]string{"component": in.Component, "vendor": in.Vendor, "product": in.Product, "model": in.Model,
			"version": in.Version, "serial": in.Serial, "hardware": in.Hardware, "cpe": in.CPE} {
			if len(tpl) > 200 {
				fail("%s.%s: at most 200 characters", p, name)
			}
		}
		if in.CPE != "" && !inventoryField.MatchString(in.CPE) && !cpePrefix.MatchString(in.CPE) {
			fail("%s.cpe: cpe:2.3:<part>:<vendor>:<product> without version, e.g. cpe:2.3:o:avm:fritz\\!os", p)
		}
	}
}

// fill replaces {label} with the sample's label (trimmed, control characters removed).
func fill(tpl string, labels map[string]string) string {
	if tpl == "" {
		return ""
	}
	out := inventoryField.ReplaceAllStringFunc(tpl, func(m string) string { return labels[m[1:len(m)-1]] })
	out = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, out)
	out = strings.Join(strings.Fields(out), " ")
	if len(out) > 200 {
		n := 200
		for n > 0 && !utf8.RuneStart(out[n]) {
			n--
		}
		out = out[:n]
	}
	return out
}

// versionPart applies an inventory's versionPattern ("" when it does not match).
func versionPart(re *regexp.Regexp, v string) string {
	m := re.FindStringSubmatch(v)
	if m == nil {
		return ""
	}
	if i := re.SubexpIndex("version"); i > 0 {
		return strings.TrimSpace(m[i])
	}
	return strings.TrimSpace(m[0])
}

// InventoryItems turns the samples of one poll into the instance's inventory. Samples without a version are left out
// (the device did not report it).
func InventoryItems(d *Device, samples []Sample) []store.InventoryItem {
	if d == nil || len(d.Inventory) == 0 {
		return nil
	}
	var out []store.InventoryItem
	seen := map[string]bool{}
	for _, in := range d.Inventory {
		var where map[string]*regexp.Regexp
		for k, re := range in.Where {
			if where == nil {
				where = map[string]*regexp.Regexp{}
			}
			where[k] = regexp.MustCompile(`^(?:` + re + `)$`) // checked by validateInventory
		}
		var versionRe *regexp.Regexp
		if in.VersionPattern != "" {
			versionRe = regexp.MustCompile(in.VersionPattern) // checked by validateInventory
		}
	samples:
		for _, s := range samples {
			if s.Name != in.Metric {
				continue
			}
			for k, re := range where {
				if !re.MatchString(s.Labels[k]) {
					continue samples
				}
			}
			it := store.InventoryItem{
				Kind: in.Kind, Component: fill(in.Component, s.Labels), Vendor: fill(in.Vendor, s.Labels),
				Product: fill(in.Product, s.Labels), Model: fill(in.Model, s.Labels), Version: fill(in.Version, s.Labels),
				Serial: fill(in.Serial, s.Labels), Hardware: fill(in.Hardware, s.Labels), CPE: fill(in.CPE, s.Labels),
			}
			if versionRe != nil {
				it.Version = versionPart(versionRe, it.Version)
			}
			if it.Version == "" || seen[it.Component] {
				continue
			}
			if it.CPE != "" && !cpePrefix.MatchString(it.CPE) {
				it.CPE = "" // a label made it invalid: fall back to the curated mapping
			}
			seen[it.Component] = true
			out = append(out, it)
			if len(out) == maxInventoryItems {
				return out
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Component < out[j].Component })
	return out
}

// inventoryRefresh: an unchanged inventory is written again after this time (it keeps last_seen current).
const inventoryRefresh = time.Hour

// inventoryMisses: a component counts as gone (no longer alerting) once this many polls in a row reported an
// inventory without it. Polls without any inventory (an optional request that failed) change nothing.
const inventoryMisses = 3

// inventoryCache remembers per instance what was last written and which components are missing since when, so polls
// every minute do not write the same rows.
type inventoryCache struct {
	mu   sync.Mutex
	last map[int64]*inventoryWrite
}

type inventoryWrite struct {
	sum    [32]byte
	at     time.Time
	known  map[string]bool // components stored as current
	missed map[string]int  // known components missing from consecutive polls
}

// InventoryNotify is called after an instance's inventory changed (the firmware matcher looks at it soon).
type InventoryNotify func()

// SetInventoryNotify sets the function called after an inventory changed.
func (m *Manager) SetInventoryNotify(f InventoryNotify) { m.invNotify = f }

// recordInventory stores the inventory of a successful poll.
func (m *Manager) recordInventory(ctx context.Context, man *Manifest, inst store.ExtensionInstance, res Result) {
	if man.Device == nil || len(man.Device.Inventory) == 0 || !res.Up {
		return
	}
	items := InventoryItems(man.Device, res.Samples)
	if len(items) == 0 {
		// no inventory metric in this poll (e.g. an optional request failed): no change, nothing counts as missing
		return
	}
	present := make(map[string]bool, len(items))
	for _, it := range items {
		present[it.Component] = true
	}
	m.inv.mu.Lock()
	if m.inv.last == nil {
		m.inv.last = map[int64]*inventoryWrite{}
	}
	prev := m.inv.last[inst.ID]
	if prev == nil {
		prev = &inventoryWrite{missed: map[string]int{}}
		m.inv.last[inst.ID] = prev
	}
	// components gone for several polls in a row stop counting as current
	var gone []string
	for c := range prev.missed {
		if present[c] || !prev.known[c] {
			delete(prev.missed, c)
		}
	}
	for c := range prev.known {
		if present[c] {
			continue
		}
		prev.missed[c]++
		if prev.missed[c] >= inventoryMisses {
			gone = append(gone, c)
		}
	}
	sort.Strings(gone)
	m.inv.mu.Unlock()

	h := sha256.New()
	fmt.Fprint(h, man.ID, "\x00", inst.TenantSlug, "\x00", inst.Name)
	for _, it := range items {
		fmt.Fprint(h, "\x00", it.Kind, "\x00", it.Component, "\x00", it.Vendor, "\x00", it.Product, "\x00", it.Model, "\x00",
			it.Version, "\x00", it.Serial, "\x00", it.Hardware, "\x00", it.CPE)
	}
	for _, c := range gone {
		fmt.Fprint(h, "\x01", c)
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	now := time.Now()
	m.inv.mu.Lock()
	unchanged := prev.sum == sum && now.Sub(prev.at) < inventoryRefresh
	m.inv.mu.Unlock()
	if unchanged {
		return
	}
	changed, known, err := m.st.SyncInventory(ctx, inst.TenantSlug, inst.Name, man.ID, items, gone, now)
	if err != nil {
		if ctx.Err() == nil {
			m.log.Warn("device inventory not stored", "extension", man.ID, "instance", inst.Name, "err", err)
		}
		return
	}
	m.inv.mu.Lock()
	prev.sum, prev.at = sum, now
	prev.known = make(map[string]bool, len(known))
	for _, c := range known {
		prev.known[c] = true
	}
	m.inv.mu.Unlock()
	if changed && m.invNotify != nil {
		m.invNotify()
	}
}
