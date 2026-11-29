// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package alerting

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"ironwatch/internal/store"
)

func TestGroupImageFindings(t *testing.T) {
	web := store.ContainerImage{ID: 1, Tenant: "acme", Host: "docker01", ImageID: "sha256:" + strings.Repeat("a", 64), Tags: []string{"nginx:latest", "nginx:1.25.3"},
		Running: true, Containers: []store.ImageContainer{{Name: "web", Running: true}, {Name: "old"}}}
	untagged := store.ContainerImage{ID: 2, Tenant: "acme", Host: "docker01", ImageID: "sha256:" + strings.Repeat("b", 64), Running: true,
		Containers: []store.ImageContainer{{Name: "job", Running: true}}}
	stopped := store.ContainerImage{ID: 3, Tenant: "acme", Host: "docker01", ImageID: "sha256:" + strings.Repeat("c", 64), Tags: []string{"backup:1"}}
	f := func(im store.ContainerImage, cve, sev, fixed string) store.ImageFinding {
		return store.ImageFinding{ImageVuln: store.ImageVuln{CVE: cve, Package: "p", Severity: sev, Fixed: fixed}, Image: im}
	}
	hits := GroupImageFindings([]store.ImageFinding{
		f(web, "CVE-2024-0001", "critical", "2"),
		f(web, "CVE-2024-0001", "critical", "2"), // same CVE, another package
		f(web, "CVE-2024-0002", "critical", ""),  // no fix: left out
		f(web, "CVE-2024-0003", "high", "2"),     // not critical
		f(web, "CVE-2021-44228", "high", ""),     // exploited: whatever its severity and fix
		f(untagged, "CVE-2024-0002", "critical", ""),
		f(stopped, "CVE-2021-44228", "critical", "2"), // no running container
	}, map[string]bool{"CVE-2021-44228": true})
	want := []ImageHit{{Tenant: "acme", Host: "docker01", Image: "nginx:1.25.3", Containers: []string{"web"},
		Exploited: []string{"CVE-2021-44228"}, Critical: []string{"CVE-2024-0001"}}}
	if !reflect.DeepEqual(hits, want) {
		t.Fatalf("hits:\n got %+v\nwant %+v", hits, want)
	}
}

type imageSource struct{ *fakeSource }

func (*imageSource) ImageVulns(context.Context) ([]ImageHit, error) {
	many := make([]string, 20)
	for i := range many {
		many[i] = "CVE-2024-1" + strings.Repeat("0", 3) + string(rune('a'+i))
	}
	return []ImageHit{
		{Tenant: "acme", Host: "Docker01", Image: "nginx:1.25.3", Containers: []string{"web", "api"}, Exploited: []string{"CVE-2021-44228"}, Critical: many},
		{Tenant: "acme", Host: "docker01", Image: "empty:1"},
		{Tenant: "acme", Host: "removed01", Image: "nginx:1", Critical: []string{"CVE-2024-0001"}}, // system gone
	}, nil
}

func TestImageVulnViolations(t *testing.T) {
	hosts := []store.HostRecord{{Tenant: "acme", Site: "hq", Host: "docker01"}}
	v, err := violations(context.Background(), &imageSource{&fakeSource{}}, store.Rule{Kind: KindImageVuln}, hosts, time.Now())
	if err != nil || len(v) != 1 {
		t.Fatalf("%v %+v", err, v)
	}
	if v[0].Tenant != "acme" || v[0].Site != "hq" || v[0].Subject != "nginx:1.25.3" || v[0].Value != 21 {
		t.Fatalf("%+v", v[0])
	}
	lines := strings.Split(v[0].Details, "\n")
	if lines[0] != "CVE-2021-44228 (CISA KEV)" || len(lines) != maxImageCVEs+2 || lines[maxImageCVEs] != "…" || lines[len(lines)-1] != "containers: api, web" {
		t.Fatalf("details:\n%s", v[0].Details)
	}
	// without image scanning the rule finds nothing
	if v, err := violations(context.Background(), &fakeSource{}, store.Rule{Kind: KindImageVuln}, hosts, time.Now()); err != nil || len(v) != 0 {
		t.Fatalf("%v %+v", err, v)
	}
	if Unit(KindImageVuln) != "" || ResolveDelay(KindImageVuln) != inventoryResolveDelay {
		t.Fatal("unit or resolve delay")
	}
	msg := headlineOf("en", store.Alert{RuleKind: KindImageVuln, Host: "docker01"}, "nginx:1.25.3", "21")
	if msg != "docker01: container image nginx:1.25.3 has 21 critical or actively exploited vulnerabilities – please rebuild or update" {
		t.Fatalf("headline: %s", msg)
	}
}
