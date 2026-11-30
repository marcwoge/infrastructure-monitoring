// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package firmware

import (
	_ "embed"
	"fmt"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"

	"ironwatch/internal/store"
)

//go:embed cpemap.yaml
var builtinMap []byte

// Mapping resolves inventory items to NVD products.
type Mapping struct {
	rules []rule
}

type rule struct {
	Name    string            `yaml:"name"`
	Vendor  string            `yaml:"vendor"`
	Match   map[string]string `yaml:"match"`
	Version struct {
		Pattern string   `yaml:"pattern"`
		Formats []string `yaml:"formats"`
	} `yaml:"version"`
	CPEs []string `yaml:"cpes"`

	match   map[string]*regexp.Regexp
	pattern *regexp.Regexp
}

var matchFields = map[string]bool{"extension": true, "kind": true, "vendor": true, "product": true, "model": true, "version": true, "any": true}

// cpeName is cpe:2.3:<part>:<vendor>:<product> (the formatted string's characters, escapes allowed).
var cpeName = regexp.MustCompile(`^cpe:2\.3:[aoh]:[A-Za-z0-9._\-~%\\!]+:[A-Za-z0-9._\-~%\\!]+$`)

// formatGroup is {name} in a version format.
var formatGroup = regexp.MustCompile(`\{([a-z_][a-z0-9_]*)\}`)

// ParseMapping reads a mapping file (see cpemap.yaml).
func ParseMapping(data []byte) (*Mapping, error) {
	var doc struct {
		Rules []rule `yaml:"rules"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	for i := range doc.Rules {
		r := &doc.Rules[i]
		if r.Name == "" || len(r.CPEs) == 0 || len(r.Match) == 0 {
			return nil, fmt.Errorf("rule %d: name, match and cpes required", i)
		}
		r.match = map[string]*regexp.Regexp{}
		for k, v := range r.Match {
			if !matchFields[k] {
				return nil, fmt.Errorf("rule %q: unknown field %q", r.Name, k)
			}
			re, err := regexp.Compile("(?i)" + v)
			if err != nil {
				return nil, fmt.Errorf("rule %q: %s: %w", r.Name, k, err)
			}
			r.match[k] = re
		}
		if r.Version.Pattern != "" {
			re, err := regexp.Compile("(?i)" + r.Version.Pattern)
			if err != nil || re.SubexpIndex("v") < 0 {
				return nil, fmt.Errorf("rule %q: version pattern with the group v required", r.Name)
			}
			r.pattern = re
			if len(r.Version.Formats) == 0 {
				r.Version.Formats = []string{"{v}"}
			}
		}
		for _, c := range r.CPEs {
			if !cpeName.MatchString(c) {
				return nil, fmt.Errorf("rule %q: invalid CPE %q", r.Name, c)
			}
		}
	}
	return &Mapping{rules: doc.Rules}, nil
}

// Builtin returns the mapping shipped with Ironwatch.
func Builtin() *Mapping {
	m, err := ParseMapping(builtinMap)
	if err != nil {
		panic("firmware: built-in CPE mapping: " + err.Error())
	}
	return m
}

// Resolution is how an item is matched.
type Resolution struct {
	Rule    string   // the mapping rule ("" = CPE named by the package)
	Vendor  string   // vendor from the rule
	CPEs    []string // NVD products (none = no product known)
	Version string   // the version to compare ("" = could not be read from the reported one)
	Base    string   // the version without an update part (DSM 7.2.1-69057 for 7.2.1-69057-5; "" = same as Version)
	Model   string   // the hardware model (for NVD entries that apply only to some models)
}

// Resolve finds the NVD products and the comparable version of an inventory item.
func (m *Mapping) Resolve(extension string, it store.InventoryItem) Resolution {
	if it.CPE != "" && cpeName.MatchString(it.CPE) {
		return Resolution{CPEs: []string{it.CPE}, Version: strings.TrimSpace(it.Version), Model: it.Model}
	}
	fields := map[string]string{"extension": extension, "kind": it.Kind, "vendor": it.Vendor, "product": it.Product, "model": it.Model,
		"version": it.Version, "any": strings.Join([]string{it.Vendor, it.Product, it.Model, it.Version}, " ")}
rules:
	for _, r := range m.rules {
		for k, re := range r.match {
			if !re.MatchString(fields[k]) {
				continue rules
			}
		}
		res := Resolution{Rule: r.Name, Vendor: r.Vendor, CPEs: r.CPEs, Version: strings.TrimSpace(it.Version), Model: it.Model}
		if r.pattern != nil {
			res.Version = extract(r.pattern, r.Version.Formats, it.Version)
			if base := extract(r.pattern, []string{"{v}"}, it.Version); base != res.Version {
				res.Base = base
			}
		}
		return res
	}
	return Resolution{}
}

// extract applies a version pattern: the first format whose groups all matched.
func extract(re *regexp.Regexp, formats []string, v string) string {
	sm := re.FindStringSubmatch(v)
	if sm == nil {
		return ""
	}
	groups := map[string]string{}
	for i, name := range re.SubexpNames() {
		if name != "" {
			groups[name] = sm[i]
		}
	}
formats:
	for _, f := range formats {
		for _, g := range formatGroup.FindAllStringSubmatch(f, -1) {
			if groups[g[1]] == "" {
				continue formats
			}
		}
		return formatGroup.ReplaceAllStringFunc(f, func(s string) string { return groups[s[1:len(s)-1]] })
	}
	return ""
}
