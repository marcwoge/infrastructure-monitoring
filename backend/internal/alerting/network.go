// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package alerting

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"ironwatch/internal/store"
)

// KindNetworkVuln: a network vulnerability scan (Greenbone / OpenVAS) found a high or critical vulnerability on a
// monitored system, or one with a CVE that is actively exploited (CISA KEV). Results below the connection's quality of
// detection threshold were not imported. One alert per system and scanned address.
const KindNetworkVuln = "network_vuln"

// NetworkHit is a scanned address of a monitored system with alert-worthy findings.
type NetworkHit struct {
	Tenant, Site string
	System       string // name of the system (agent host, device or extension instance)
	Kind         string // host, device or extension
	IP           string
	Exploited    []string // CVEs in the KEV catalogue
	Findings     []string // "name (port, CVSS)", most severe first
	Count        int
}

// NetworkSource lists the network findings that can alert (implemented by the platform).
type NetworkSource interface {
	NetworkVulns(ctx context.Context) ([]NetworkHit, error)
}

// GroupNetworkFindings turns findings on monitored systems (high, critical or with a CVE in kev) into one hit per
// system and address.
func GroupNetworkFindings(findings []store.GreenboneFinding, kev map[string]bool) []NetworkHit {
	idx := map[string]int{}
	var out []NetworkHit
	seenCVE := map[string]bool{}
	// the same test on the same port, reported by two connections (e.g. two Greenbone installations scanning the
	// same network), counts once
	seenFinding := map[string]bool{}
	for _, f := range findings {
		if f.SystemKind == "" {
			continue
		}
		var exploited []string
		for _, c := range f.CVEs {
			if kev[c] {
				exploited = append(exploited, c)
			}
		}
		if len(exploited) == 0 && f.Severity != "critical" && f.Severity != "high" {
			continue
		}
		key := f.Tenant + "|" + f.SystemKind + "|" + strconv.FormatInt(f.SystemID, 10) + "|" + f.IP
		i, ok := idx[key]
		if !ok {
			i = len(out)
			idx[key] = i
			out = append(out, NetworkHit{Tenant: f.Tenant, Site: f.Site, System: f.System, Kind: f.SystemKind, IP: f.IP})
		}
		h := &out[i]
		for _, c := range exploited {
			if !seenCVE[key+"|"+c] {
				seenCVE[key+"|"+c] = true
				h.Exploited = append(h.Exploited, c)
			}
		}
		if fk := key + "|" + f.Port + "|" + f.OID; !seenFinding[fk] {
			seenFinding[fk] = true
			h.Count++
			h.Findings = append(h.Findings, fmt.Sprintf("%s (%s, CVSS %.1f)", f.Name, f.Port, f.Score))
		}
	}
	return out
}

// maxNetworkLines limits the findings listed in a notification.
const maxNetworkLines = 15

func networkViolations(ctx context.Context, src Source, hosts []store.HostRecord) ([]Violation, error) {
	ns, ok := src.(NetworkSource)
	if !ok {
		return nil, nil
	}
	hits, err := ns.NetworkVulns(ctx)
	if err != nil {
		return nil, err
	}
	known := map[string]bool{}
	for _, h := range hosts {
		known[h.Tenant+"|"+strings.ToLower(h.Host)] = true
	}
	var out []Violation
	for _, h := range hits {
		if h.Count == 0 || (h.Kind == "host" && !known[h.Tenant+"|"+strings.ToLower(h.System)]) {
			continue // nothing to report, or the system was removed
		}
		var lines []string
		if len(h.Exploited) > 0 {
			sort.Strings(h.Exploited)
			lines = append(lines, "CISA KEV: "+strings.Join(h.Exploited, ", "))
		}
		for i, f := range h.Findings {
			if i == maxNetworkLines {
				lines = append(lines, "…")
				break
			}
			lines = append(lines, f)
		}
		out = append(out, Violation{
			Tenant: h.Tenant, Site: h.Site, Host: h.System, Subject: h.IP, Value: float64(h.Count), Details: strings.Join(lines, "\n"),
		})
	}
	return out, nil
}
