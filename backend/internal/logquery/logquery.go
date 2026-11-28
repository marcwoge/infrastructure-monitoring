// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

// Package logquery turns a structured log search (the log explorer's filters and search box) into LogsQL, so users
// never write raw LogsQL (which could bypass the tenant restriction). Used by the log explorer and log alert rules.
package logquery

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Severity values differ per source (journal: err/crit, syslog: error/critical,
// eventlog: error/critical); the explorer filters by class instead.
var (
	ErrorLevels   = []string{"emerg", "emergency", "alert", "crit", "critical", "err", "error", "fatal", "panic"}
	WarningLevels = []string{"warn", "warning"}
	Classes       = []string{"error", "warning", "info"}
)

func LevelClass(level string) string {
	l := strings.ToLower(level)
	switch {
	case slices.Contains(ErrorLevels, l):
		return "error"
	case slices.Contains(WarningLevels, l):
		return "warning"
	}
	return "info"
}

// Filter is a structured log search.
type Filter struct {
	Tenants []string `json:"tenants,omitempty"`
	Hosts   []string `json:"hosts,omitempty"`
	Sources []string `json:"sources,omitempty"`
	Levels  []string `json:"levels,omitempty"` // classes: error, warning, info
	Text    string   `json:"text,omitempty"`
}

func QuoteAll(values []string) string {
	q := make([]string, len(values))
	for i, v := range values {
		q[i] = strconv.Quote(v)
	}
	return strings.Join(q, ", ")
}

// Build returns the LogsQL filter for f; restrict (e.g. the user's tenants) is prepended unless empty.
func Build(restrict string, f Filter) string {
	var parts []string
	if restrict != "" {
		parts = append(parts, restrict)
	}
	for _, fv := range []struct {
		field  string
		values []string
	}{{"tenant", f.Tenants}, {"host", f.Hosts}, {"source", f.Sources}} {
		if len(fv.values) > 0 {
			parts = append(parts, fv.field+":in("+QuoteAll(fv.values)+")")
		}
	}
	if len(f.Levels) > 0 && len(f.Levels) < len(Classes) {
		var or []string
		for _, c := range f.Levels {
			switch c {
			case "error":
				or = append(or, levelMatch(ErrorLevels))
			case "warning":
				or = append(or, levelMatch(WarningLevels))
			case "info":
				or = append(or, "-"+levelMatch(append(slices.Clone(ErrorLevels), WarningLevels...)))
			}
		}
		if len(or) > 0 {
			parts = append(parts, "("+strings.Join(or, " OR ")+")")
		}
	}
	parts = append(parts, TextFilters(f.Text)...)
	if len(parts) == 0 {
		return "*"
	}
	return strings.Join(parts, " ")
}

// levelMatch matches the level field case-insensitively (sources differ: "ERROR", "err", "Error").
func levelMatch(levels []string) string {
	return "level:~" + strconv.Quote("(?i)^("+strings.Join(levels, "|")+")$")
}

var (
	textToken  = regexp.MustCompile(`-?(?:[A-Za-z_][A-Za-z0-9_.]*:)?(?:"(?:[^"\\]|\\.)*"|\S+)`)
	fieldToken = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_.]*):(.+)$`)
)

// TextFilters turns the search box into case-insensitive LogsQL filters:
// word, "exact phrase", prefix*, field:value, and -term to exclude.
var numCompare = regexp.MustCompile(`^(>=|<=|>|<)(-?\d+(?:\.\d+)?)$`)

func TextFilters(text string) []string {
	var out []string
	for _, tok := range textToken.FindAllString(text, 20) {
		neg := ""
		if strings.HasPrefix(tok, "-") && len(tok) > 1 {
			neg, tok = "-", tok[1:]
		}
		field := ""
		if m := fieldToken.FindStringSubmatch(tok); m != nil && !strings.HasPrefix(tok, `"`) {
			field, tok = m[1]+":", m[2]
		}
		// numeric comparison on a field, e.g. duration_ms:>500
		if c := numCompare.FindStringSubmatch(tok); field != "" && c != nil {
			out = append(out, neg+field+c[1]+c[2])
			continue
		}
		prefix := false
		if strings.HasPrefix(tok, `"`) && strings.HasSuffix(tok, `"`) && len(tok) >= 2 {
			if u, err := strconv.Unquote(tok); err == nil {
				tok = u
			} else {
				tok = tok[1 : len(tok)-1]
			}
		} else if strings.HasSuffix(tok, "*") && len(tok) > 1 {
			prefix, tok = true, strings.TrimSuffix(tok, "*")
		}
		if tok == "" || !utf8.ValidString(tok) {
			continue
		}
		f := neg + field + "i(" + strconv.Quote(tok)
		if prefix {
			f += "*"
		}
		out = append(out, f+")")
	}
	return out
}
