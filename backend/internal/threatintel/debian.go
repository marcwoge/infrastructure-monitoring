// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package threatintel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// DefaultDebianURL is the complete data of the Debian security tracker (all source packages, CVEs and releases).
const DefaultDebianURL = "https://security-tracker.debian.org/tracker/data/json"

// DebianFix is the state of a CVE in one Debian release according to the Debian security tracker.
type DebianFix struct {
	Release      string `json:"release"`                // codename, e.g. trixie
	Package      string `json:"package"`                // source package, e.g. linux
	Status       string `json:"status"`                 // fixed, open, notAffected, undetermined
	FixedVersion string `json:"fixedVersion,omitempty"` // version with the fix (status fixed)
	Urgency      string `json:"urgency,omitempty"`      // e.g. unimportant, low, medium, high, not yet assigned
	NoDSA        string `json:"noDsa,omitempty"`        // no security update planned: postponed, ignored or no-dsa
}

type debRelease struct {
	status, fixed, urgency, nodsa string
}

type debSource struct {
	name     string
	releases map[string]debRelease
}

// debianCodenames maps the major version Wazuh reports to the Debian codename the tracker uses.
var debianCodenames = map[string]string{
	"9": "stretch", "10": "buster", "11": "bullseye", "12": "bookworm", "13": "trixie", "14": "forky", "15": "duke",
}

// DebianRelease returns the tracker codename for an OS as reported by Wazuh (platform "debian", version "13" or
// "13.2"); "" for other systems.
func DebianRelease(platform, version string) string {
	if !strings.EqualFold(strings.TrimSpace(platform), "debian") {
		return ""
	}
	major, _, _ := strings.Cut(strings.TrimSpace(version), ".")
	if c, ok := debianCodenames[major]; ok {
		return c
	}
	if v := strings.ToLower(strings.TrimSpace(version)); strings.Contains(v, "sid") || strings.Contains(v, "unstable") {
		return "sid"
	}
	return ""
}

// Debian returns the tracker's state of a CVE in a release. `binaries` are the affected binary packages (as Wazuh
// reports them); they pick the source package when the CVE is listed for several.
func (s *Store) Debian(cve, release string, binaries []string) (DebianFix, bool) {
	if s == nil || release == "" {
		return DebianFix{}, false
	}
	s.mu.RLock()
	sources := s.debian[strings.ToUpper(strings.TrimSpace(cve))]
	s.mu.RUnlock()
	var cands []debSource
	for _, src := range sources {
		if _, ok := src.releases[release]; ok {
			cands = append(cands, src)
		}
	}
	if len(cands) == 0 {
		return DebianFix{}, false
	}
	pick := cands[0]
	if len(cands) > 1 {
		best, bestLen := -1, -1
		for i, c := range cands {
			for _, b := range binaries {
				if (b == c.name || strings.HasPrefix(b, c.name+"-")) && len(c.name) > bestLen {
					best, bestLen = i, len(c.name)
				}
			}
		}
		if best >= 0 {
			pick = cands[best]
		} else {
			// no name matches: show the least favourable state
			for _, c := range cands[1:] {
				if statusRank[fixStatus(c.releases[release])] < statusRank[fixStatus(pick.releases[release])] {
					pick = c
				}
			}
		}
	}
	r := pick.releases[release]
	f := DebianFix{Release: release, Package: pick.name, Status: fixStatus(r), Urgency: r.urgency, NoDSA: r.nodsa}
	if f.Status == "fixed" {
		f.FixedVersion = r.fixed
	}
	return f, true
}

var statusRank = map[string]int{"open": 0, "undetermined": 1, "fixed": 2, "notAffected": 3}

func fixStatus(r debRelease) string {
	switch r.status {
	case "resolved":
		if r.fixed == "0" {
			return "notAffected"
		}
		return "fixed"
	case "open":
		return "open"
	default:
		return "undetermined"
	}
}

// loadDebian streams the tracker JSON ({"source": {"CVE-…": {"releases": {"trixie": {…}}}}}) and keeps the CVEs
// in `want` (nil = all).
func (s *Store) loadDebian(ctx context.Context, want map[string]bool) (map[string][]debSource, error) {
	body, err := s.get(ctx, s.DebianURL)
	if err != nil {
		return nil, fmt.Errorf("Debian: %w", err)
	}
	defer body.Close()
	dec := json.NewDecoder(io.LimitReader(body, 1<<30))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, fmt.Errorf("Debian: unexpected data (%v)", err)
	}
	out := map[string][]debSource{}
	packages := 0
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("Debian: %w", err)
		}
		name, _ := tok.(string)
		var cves map[string]struct {
			Releases map[string]struct {
				Status      string `json:"status"`
				Fixed       string `json:"fixed_version"`
				Urgency     string `json:"urgency"`
				NoDSA       string `json:"nodsa"`
				NoDSAReason string `json:"nodsa_reason"`
			} `json:"releases"`
		}
		if err := dec.Decode(&cves); err != nil {
			return nil, fmt.Errorf("Debian: %s: %w", name, err)
		}
		packages++
		for id, c := range cves {
			id = strings.ToUpper(id)
			if want != nil && !want[id] {
				continue
			}
			src := debSource{name: name, releases: make(map[string]debRelease, len(c.Releases))}
			for rel, r := range c.Releases {
				nodsa := r.NoDSAReason
				if nodsa == "" && r.NoDSA != "" {
					nodsa = "no-dsa"
				}
				src.releases[rel] = debRelease{status: r.Status, fixed: r.Fixed, urgency: r.Urgency, nodsa: nodsa}
			}
			out[id] = append(out[id], src)
		}
	}
	if packages == 0 {
		return nil, errors.New("Debian: empty tracker data")
	}
	return out, nil
}
