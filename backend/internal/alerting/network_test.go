// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package alerting

import (
	"context"
	"strings"
	"testing"

	"ironwatch/internal/store"
)

type networkSrc struct {
	Source
	hits []NetworkHit
}

func (n networkSrc) NetworkVulns(context.Context) ([]NetworkHit, error) { return n.hits, nil }

func TestNetworkFindings(t *testing.T) {
	m := func(kind string, id int64, name string) store.GreenboneMatch {
		return store.GreenboneMatch{Tenant: "acme", SystemKind: kind, SystemID: id, System: name, Site: "hq"}
	}
	f := func(match store.GreenboneMatch, ip, port, sev string, score float64, cves ...string) store.GreenboneFinding {
		return store.GreenboneFinding{IP: ip, Port: port, Name: "Finding " + port, Severity: sev, Score: score, CVEs: cves, GreenboneMatch: match}
	}
	hits := GroupNetworkFindings([]store.GreenboneFinding{
		f(m("host", 1, "web01"), "192.0.2.10", "443/tcp", "critical", 9.8, "CVE-2026-10001"),
		f(m("host", 1, "web01"), "192.0.2.10", "443/tcp", "critical", 9.8, "CVE-2026-10001"), // same finding, second connection
		f(m("host", 1, "web01"), "192.0.2.10", "8443/tcp", "high", 7.5, "CVE-2026-10001"),    // same CVE again
		f(m("host", 1, "web01"), "192.0.2.10", "22/tcp", "medium", 5.3),                      // medium: left out
		f(m("host", 1, "web01"), "192.0.2.11", "25/tcp", "medium", 5.0, "CVE-2026-10009"),    // exploited: whatever its severity
		f(store.GreenboneMatch{Tenant: "acme"}, "192.0.2.99", "80/tcp", "critical", 10),      // no system
	}, map[string]bool{"CVE-2026-10001": true, "CVE-2026-10009": true})
	if len(hits) != 2 || hits[0].Count != 2 || strings.Join(hits[0].Exploited, ",") != "CVE-2026-10001" || hits[1].IP != "192.0.2.11" || hits[1].Count != 1 {
		t.Fatalf("hits: %+v", hits)
	}

	// a removed system does not alert; the subject is the scanned address
	src := networkSrc{hits: append(hits, NetworkHit{Tenant: "acme", System: "gone", Kind: "host", IP: "192.0.2.50", Count: 1, Findings: []string{"x"}})}
	v, err := networkViolations(context.Background(), src, []store.HostRecord{{Tenant: "acme", Host: "WEB01", Site: "hq"}})
	if err != nil || len(v) != 2 {
		t.Fatalf("violations: %+v %v", v, err)
	}
	if v[0].Host != "web01" || v[0].Subject != "192.0.2.10" || v[0].Value != 2 || !strings.HasPrefix(v[0].Details, "CISA KEV: CVE-2026-10001\n") {
		t.Fatalf("violation: %+v", v[0])
	}
	if ResolveDelay(KindNetworkVuln) != inventoryResolveDelay || Unit(KindNetworkVuln) != "" {
		t.Fatal("rule properties")
	}
}
