// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"ironwatch/internal/alerting"
	"ironwatch/internal/store"
)

// seedFirmware stores the inventory of two devices of two tenants and an assessment for each.
func seedFirmware(t *testing.T, e *env) (bmc, router store.InventoryRecord) {
	t.Helper()
	ctx := context.Background()
	t0 := time.Now().Add(-48 * time.Hour)
	if changed, err := e.st.SyncInventory(ctx, "acme", "bmc01", "redfish-bmc", []store.InventoryItem{
		{Kind: "bmc", Component: "BMC iDRAC.Embedded.1", Model: "14G Monolithic", Version: "4.40.00.00"},
		{Kind: "bios", Component: "BIOS System.Embedded.1", Vendor: "Dell Inc.", Product: "BIOS", Model: "PowerEdge R640", Version: "2.19.1"},
	}, t0); err != nil || !changed {
		t.Fatalf("sync: %v %v", changed, err)
	}
	if _, err := e.st.SyncInventory(ctx, "other", "router", "avm-fritzbox", []store.InventoryItem{
		{Kind: "os", Vendor: "AVM", Product: "FRITZ!OS", Model: "FRITZ!Box 7590", Version: "154.07.57"},
	}, t0); err != nil {
		t.Fatal(err)
	}
	items, err := e.st.ListInventory(ctx, store.InventoryQuery{})
	if err != nil || len(items) != 3 {
		t.Fatalf("inventory: %v %v", items, err)
	}
	for _, it := range items {
		switch it.Component {
		case "BMC iDRAC.Embedded.1":
			bmc = it
		case "":
			router = it
		}
	}
	at := time.Now()
	if ok, err := e.st.SaveFirmwareAssessment(ctx, bmc.ID, bmc.Version, store.FirmwareAssessed, "cpe:2.3:o:dell:idrac9_firmware", "4.40.00.00", false,
		[]store.FirmwareVuln{
			{CVE: "CVE-2021-21538", Severity: "critical", Score: 9.8, Fixed: "4.40.10.00", Source: "nvd"},
			{CVE: "CVE-2022-34435", Severity: "medium", Score: 6.5, Fixed: "6.00.30.00", Source: "nvd"},
			{CVE: "CVE-2020-26198", Severity: "critical", Score: 9.6, Source: "nvd"}, // no fix known
		}, at); err != nil || !ok {
		t.Fatalf("assessment: %v %v", ok, err)
	}
	if _, err := e.st.SaveFirmwareAssessment(ctx, router.ID, router.Version, store.FirmwareAssessed, `cpe:2.3:o:avm:fritz\!os`, "07.57", false,
		[]store.FirmwareVuln{{CVE: "CVE-2017-8087", Severity: "low", Score: 2.4, Source: "nvd"}}, at); err != nil {
		t.Fatal(err)
	}
	return bmc, router
}

func TestFirmwareAPI(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a := e.adminClient()
	a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "acme", "name": "Acme"}, 201)
	a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "other", "name": "Other"}, 201)
	bmc, _ := seedFirmware(t, e)
	for _, h := range []store.HostRecord{{Tenant: "acme", Host: "bmc01", OS: "network"}, {Tenant: "other", Host: "router", OS: "network"}} {
		h.LastSeen = time.Now()
		if err := e.st.UpsertHost(ctx, h); err != nil {
			t.Fatal(err)
		}
	}
	hosts, _ := e.st.ListHosts(ctx)
	hostID := map[string]int64{}
	for _, h := range hosts {
		hostID[h.Host] = h.ID
	}

	var list struct {
		Items []map[string]any
	}
	_ = json.Unmarshal(a.expect("GET", "/api/v1/security/firmware", nil, 200).raw, &list)
	if len(list.Items) != 3 {
		t.Fatalf("items: %v", list.Items)
	}
	first := list.Items[0] // ordered by tenant, host, component: the BIOS of bmc01
	if first["component"] != "BIOS System.Embedded.1" || first["status"] != "pending" || first["hostId"] != float64(hostID["bmc01"]) {
		t.Fatalf("BIOS item: %v", first)
	}
	if v := list.Items[1]["vulns"].(map[string]any); v["critical"] != 2.0 || v["medium"] != 1.0 || list.Items[1]["fixable"] != 2.0 || list.Items[1]["status"] != "assessed" {
		t.Fatalf("BMC item: %v", list.Items[1])
	}

	var vl struct {
		Vulnerabilities []map[string]any
		Total           int
	}
	_ = json.Unmarshal(a.expect("GET", "/api/v1/security/firmware/vulnerabilities?severity=critical", nil, 200).raw, &vl)
	if vl.Total != 2 || vl.Vulnerabilities[0]["id"] != "CVE-2021-21538" || vl.Vulnerabilities[0]["fixed"] != "4.40.10.00" ||
		vl.Vulnerabilities[0]["item"].(map[string]any)["host"] != "bmc01" {
		t.Fatalf("critical: %+v", vl)
	}
	_ = json.Unmarshal(a.expect("GET", "/api/v1/security/firmware/vulnerabilities?q=fritz", nil, 200).raw, &vl)
	if vl.Total != 1 || vl.Vulnerabilities[0]["id"] != "CVE-2017-8087" {
		t.Fatalf("search: %+v", vl)
	}
	_ = json.Unmarshal(a.expect("GET", "/api/v1/security/firmware/vulnerabilities?vendor=AVM", nil, 200).raw, &vl)
	if vl.Total != 1 || vl.Vulnerabilities[0]["id"] != "CVE-2017-8087" {
		t.Fatalf("vendor: %+v", vl)
	}
	// the vendor of the matched NVD product when the package names none
	_ = json.Unmarshal(a.expect("GET", "/api/v1/security/firmware/vulnerabilities?vendor=dell", nil, 200).raw, &vl)
	if vl.Total != 3 {
		t.Fatalf("vendor from CPE: %+v", vl)
	}
	// no KEV data: "exploited only" finds nothing rather than everything
	_ = json.Unmarshal(a.expect("GET", "/api/v1/security/firmware/vulnerabilities?exploited=1", nil, 200).raw, &vl)
	if vl.Total != 0 {
		t.Fatalf("exploited without KEV data: %+v", vl)
	}

	// tenant isolation: a viewer of "other" sees only the router
	v := e.loginAs(a, "viewer-other", "viewer", []string{"other"})
	_ = json.Unmarshal(v.expect("GET", "/api/v1/security/firmware", nil, 200).raw, &list)
	if len(list.Items) != 1 || list.Items[0]["host"] != "router" {
		t.Fatalf("other tenant's inventory: %v", list.Items)
	}
	_ = json.Unmarshal(v.expect("GET", "/api/v1/security/firmware/vulnerabilities", nil, 200).raw, &vl)
	if vl.Total != 1 || vl.Vulnerabilities[0]["id"] != "CVE-2017-8087" {
		t.Fatalf("other tenant's vulnerabilities: %+v", vl)
	}
	// asking for a system of another tenant by name does not help
	_ = json.Unmarshal(v.expect("GET", "/api/v1/security/firmware/vulnerabilities?tenant=acme&host=bmc01", nil, 200).raw, &vl)
	if vl.Total != 0 {
		t.Fatalf("other tenant's system by name: %+v", vl)
	}
	v.expect("GET", "/api/v1/hosts/"+itoa(hostID["bmc01"])+"/firmware", nil, 404)
	v.expect("GET", "/api/v1/hosts/"+itoa(hostID["router"])+"/firmware", nil, 200)

	// firmware update: the history records it, the item is assessed again, unchanged polls change nothing
	if changed, err := e.st.SyncInventory(ctx, "acme", "bmc01", "redfish-bmc", []store.InventoryItem{
		{Kind: "bmc", Component: "BMC iDRAC.Embedded.1", Model: "14G Monolithic", Version: "4.40.00.00"},
	}, time.Now()); err != nil || changed {
		t.Fatalf("unchanged: %v %v", changed, err)
	}
	if changed, err := e.st.SyncInventory(ctx, "acme", "bmc01", "redfish-bmc", []store.InventoryItem{
		{Kind: "bmc", Component: "BMC iDRAC.Embedded.1", Model: "14G Monolithic", Version: "7.20.10.50"},
	}, time.Now()); err != nil || !changed {
		t.Fatalf("updated: %v %v", changed, err)
	}
	// the old assessment does not overwrite the new version's
	if ok, err := e.st.SaveFirmwareAssessment(ctx, bmc.ID, "4.40.00.00", store.FirmwareAssessed, "", "", false, nil, time.Now()); err != nil || ok {
		t.Fatalf("stale assessment saved: %v %v", ok, err)
	}
	var host struct {
		Items           []map[string]any
		History         []store.FirmwareChange
		Vulnerabilities []map[string]any
	}
	_ = json.Unmarshal(a.expect("GET", "/api/v1/hosts/"+itoa(hostID["bmc01"])+"/firmware", nil, 200).raw, &host)
	if len(host.Items) != 2 || len(host.History) != 1 || host.History[0].Previous != "4.40.00.00" || host.History[0].Version != "7.20.10.50" {
		t.Fatalf("system page: %+v", host)
	}
	for _, it := range host.Items {
		if it["component"] == "BMC iDRAC.Embedded.1" && (it["status"] != "pending" || it["version"] != "7.20.10.50") {
			t.Fatalf("updated item: %v", it)
		}
	}
	// the findings of the old version stay until the matcher ran again
	if len(host.Vulnerabilities) != 3 {
		t.Fatalf("findings: %v", host.Vulnerabilities)
	}

	// no extension instance behind the inventory (package removed, instance deleted): purged with its history
	if n, err := e.st.PurgeInventory(ctx, time.Now().Add(-7*24*time.Hour)); err != nil || n != 3 {
		t.Fatalf("purge: %d %v", n, err)
	}
	if h, err := e.st.FirmwareHistory(ctx, "acme", "bmc01", 10); err != nil || len(h) != 0 {
		t.Fatalf("history after purge: %v %v", h, err)
	}
}

// The alert rule: exploited (KEV) or critical with a fix, one alert per inventory item.
func TestFirmwareVulnRule(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	seedFirmware(t, e)
	findings, _, err := e.st.FirmwareFindings(ctx, store.FirmwareFindingQuery{Alerting: true, KEV: []string{"CVE-2017-8087"}})
	if err != nil || len(findings) != 2 || findings[0].CVE != "CVE-2017-8087" || findings[1].CVE != "CVE-2021-21538" {
		t.Fatalf("alerting findings: %+v %v", findings, err)
	}
	hits := alerting.GroupFirmwareFindings(findings, map[string]bool{"CVE-2017-8087": true})
	if len(hits) != 2 {
		t.Fatalf("hits: %+v", hits)
	}
	for _, h := range hits {
		switch h.Host {
		case "router":
			if len(h.Exploited) != 1 || h.Subject != "AVM FRITZ!OS" {
				t.Errorf("router: %+v", h)
			}
		case "bmc01":
			if len(h.Critical) != 1 || h.Subject != "BMC iDRAC.Embedded.1" || h.Fixed != "4.40.10.00" {
				t.Errorf("bmc01: %+v", h)
			}
		}
	}
	if f, total, err := e.st.FirmwareFindings(ctx, store.FirmwareFindingQuery{Tenants: []string{"nobody"}}); err != nil || len(f) != 0 || total != 0 {
		t.Fatalf("tenant scope: %d %d %v", len(f), total, err)
	}
	if cves, err := e.st.FirmwareCVEs(ctx); err != nil || len(cves) != 4 {
		t.Fatalf("CVEs: %v %v", cves, err)
	}
	if alerting.Unit(alerting.KindFirmwareVuln) != "" || alerting.ResolveDelay(alerting.KindFirmwareVuln) == 0 {
		t.Fatal("rule unit or resolve delay")
	}
}
