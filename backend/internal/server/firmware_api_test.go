// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"testing"
	"time"

	"ironwatch/internal/alerting"
	"ironwatch/internal/extensions"
	"ironwatch/internal/store"
)

// seedFirmware stores the inventory of two devices of two tenants and an assessment for each.
func seedFirmware(t *testing.T, e *env) (bmc, router store.InventoryRecord) {
	t.Helper()
	ctx := context.Background()
	t0 := time.Now().Add(-48 * time.Hour)
	if changed, _, err := e.st.SyncInventory(ctx, "acme", "bmc01", "redfish-bmc", []store.InventoryItem{
		{Kind: "bmc", Component: "BMC iDRAC.Embedded.1", Model: "14G Monolithic", Version: "4.40.00.00"},
		{Kind: "bios", Component: "BIOS System.Embedded.1", Vendor: "Dell Inc.", Product: "BIOS", Model: "PowerEdge R640", Version: "2.19.1"},
	}, nil, t0); err != nil || !changed {
		t.Fatalf("sync: %v %v", changed, err)
	}
	if _, _, err := e.st.SyncInventory(ctx, "other", "router", "avm-fritzbox", []store.InventoryItem{
		{Kind: "os", Vendor: "AVM", Product: "FRITZ!OS", Model: "FRITZ!Box 7590", Version: "154.07.57"},
	}, nil, t0); err != nil {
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
	if ok, err := e.st.SaveFirmwareAssessment(ctx, bmc.ID, bmc.Version, store.FirmwareAssessment{Status: store.FirmwareAssessed,
		MatchedCPE: "cpe:2.3:o:dell:idrac9_firmware", MatchVersion: "4.40.00.00", Vulns: []store.FirmwareVuln{
			{CVE: "CVE-2021-21538", Severity: "critical", Score: 9.8, Fixed: "4.40.10.00", Source: "nvd"},
			{CVE: "CVE-2022-34435", Severity: "medium", Score: 6.5, Fixed: "6.00.30.00", Source: "nvd"},
			{CVE: "CVE-2020-26198", Severity: "critical", Score: 9.6, Source: "nvd"}, // no fix known
			// only for some hardware models: shown, not counted, no alert
			{CVE: "CVE-2024-0009", Severity: "critical", Score: 9.0, Fixed: "5.0", Source: "nvd", Possible: true},
		}}, at); err != nil || !ok {
		t.Fatalf("assessment: %v %v", ok, err)
	}
	if _, err := e.st.SaveFirmwareAssessment(ctx, router.ID, router.Version, store.FirmwareAssessment{Status: store.FirmwareAssessed,
		MatchedCPE: `cpe:2.3:o:avm:fritz\!os`, MatchVersion: "07.57",
		Vulns: []store.FirmwareVuln{{CVE: "CVE-2017-8087", Severity: "low", Score: 2.4, Source: "nvd"}}}, at); err != nil {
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
	if v := list.Items[1]["vulns"].(map[string]any); v["critical"] != 2.0 || v["medium"] != 1.0 || list.Items[1]["fixable"] != 2.0 ||
		list.Items[1]["status"] != "assessed" || list.Items[1]["possible"] != 1.0 {
		t.Fatalf("BMC item: %v", list.Items[1])
	}

	var vl struct {
		Vulnerabilities []map[string]any
		Total           int
	}
	_ = json.Unmarshal(a.expect("GET", "/api/v1/security/firmware/vulnerabilities?severity=critical", nil, 200).raw, &vl)
	if vl.Total != 3 || vl.Vulnerabilities[0]["id"] != "CVE-2021-21538" || vl.Vulnerabilities[2]["possible"] != true || vl.Vulnerabilities[0]["fixed"] != "4.40.10.00" ||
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
	if vl.Total != 4 {
		t.Fatalf("vendor from CPE: %+v", vl)
	}
	// a system by name without tenant
	_ = json.Unmarshal(a.expect("GET", "/api/v1/security/firmware/vulnerabilities?host=router", nil, 200).raw, &vl)
	if vl.Total != 1 || vl.Vulnerabilities[0]["id"] != "CVE-2017-8087" {
		t.Fatalf("host without tenant: %+v", vl)
	}
	// no KEV data: "exploited only" finds nothing rather than everything
	_ = json.Unmarshal(a.expect("GET", "/api/v1/security/firmware/vulnerabilities?exploited=1", nil, 200).raw, &vl)
	if vl.Total != 0 {
		t.Fatalf("exploited without KEV data: %+v", vl)
	}

	// tenant isolation: a viewer of "other" sees only the router
	v := e.loginAs(a, "viewer-other", "viewer", []string{"other"})
	var scoped struct {
		Items  []map[string]any
		Status map[string]any
	}
	_ = json.Unmarshal(v.expect("GET", "/api/v1/security/firmware", nil, 200).raw, &scoped)
	if _, ok := scoped.Status["items"]; !ok || scoped.Status["items"] != 0.0 || scoped.Status["products"] != 0.0 {
		t.Fatalf("restricted viewer sees counters of all tenants: %v", scoped.Status)
	}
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
	if changed, _, err := e.st.SyncInventory(ctx, "acme", "bmc01", "redfish-bmc", []store.InventoryItem{
		{Kind: "bmc", Component: "BMC iDRAC.Embedded.1", Model: "14G Monolithic", Version: "4.40.00.00"},
	}, nil, time.Now()); err != nil || changed {
		t.Fatalf("unchanged: %v %v", changed, err)
	}
	if changed, _, err := e.st.SyncInventory(ctx, "acme", "bmc01", "redfish-bmc", []store.InventoryItem{
		{Kind: "bmc", Component: "BMC iDRAC.Embedded.1", Model: "14G Monolithic", Version: "7.20.10.50"},
	}, nil, time.Now()); err != nil || !changed {
		t.Fatalf("updated: %v %v", changed, err)
	}
	// the old assessment does not overwrite the new version's
	if ok, err := e.st.SaveFirmwareAssessment(ctx, bmc.ID, "4.40.00.00", store.FirmwareAssessment{Status: store.FirmwareAssessed}, time.Now()); err != nil || ok {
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
	if len(host.Vulnerabilities) != 4 {
		t.Fatalf("findings: %v", host.Vulnerabilities)
	}

	// components gone for several polls no longer alert (renamed), but stay listed until purged
	if _, cur, err := e.st.SyncInventory(ctx, "acme", "bmc01", "redfish-bmc", []store.InventoryItem{
		{Kind: "bmc", Component: "BMC 1", Model: "14G Monolithic", Version: "7.20.10.50"},
	}, []string{"BMC iDRAC.Embedded.1", "BIOS System.Embedded.1"}, time.Now()); err != nil || len(cur) != 1 || cur[0] != "BMC 1" {
		t.Fatal(cur, err)
	}
	if f, _, err := e.st.FirmwareFindings(ctx, store.FirmwareFindingQuery{Alerting: true, Host: "bmc01"}); err != nil || len(f) != 0 {
		t.Fatalf("alerting for a component no longer reported: %+v %v", f, err)
	}
	if items, _ := e.st.ListInventory(ctx, store.InventoryQuery{Host: "bmc01"}); len(items) != 3 {
		t.Fatalf("items after rename: %+v", items)
	}

	// no extension instance behind the inventory (package removed, instance deleted): purged with its history
	if n, err := e.st.PurgeInventory(ctx, time.Now().Add(-7*24*time.Hour)); err != nil || n != 4 {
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
	if cves, err := e.st.FirmwareCVEs(ctx); err != nil || len(cves) != 5 {
		t.Fatalf("CVEs: %v %v", cves, err)
	}
	if alerting.Unit(alerting.KindFirmwareVuln) != "" || alerting.ResolveDelay(alerting.KindFirmwareVuln) == 0 {
		t.Fatal("rule unit or resolve delay")
	}
}

// Devices with assessed firmware count in the security score: certain critical findings, each CVE once per system;
// possibly affected ones do not count.
func TestFirmwareScore(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a := e.adminClient()
	a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "acme", "name": "Acme"}, 201)
	a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "other", "name": "Other"}, 201)
	seedFirmware(t, e)
	for _, h := range []store.HostRecord{{Tenant: "acme", Host: "bmc01", OS: "network"}, {Tenant: "acme", Host: "switch9", OS: "network"}} {
		h.LastSeen = time.Now()
		if err := e.st.UpsertHost(ctx, h); err != nil {
			t.Fatal(err)
		}
	}
	r := a.expect("GET", "/api/v1/security/score?tenant=acme", nil, 200)
	acme := r.body["tenant"].(map[string]any)
	systems := acme["systems"].([]any)
	// only the device with assessed firmware is scored, not every device
	if len(systems) != 1 || systems[0].(map[string]any)["host"] != "bmc01" {
		t.Fatalf("systems: %s", r.raw)
	}
	bmc := systems[0].(map[string]any)
	var crit map[string]any
	for _, d := range bmc["deductions"].([]any) {
		if d.(map[string]any)["category"] == "firmware_critical" {
			crit = d.(map[string]any)
		}
	}
	// CVE-2021-21538 and CVE-2020-26198 (critical, certain): 2 × 2 points; CVE-2024-0009 is only possible
	if crit == nil || crit["count"] != 2.0 || crit["points"] != 4.0 || bmc["score"] != 96.0 {
		t.Fatalf("bmc01: %v", bmc)
	}
	if cov := r.body["coverage"].(map[string]any); cov["firmware"] != true {
		t.Fatalf("coverage: %v", r.body["coverage"])
	}
}

// One poll without the inventory metric does not end the firmware alerts: a component counts as gone only after
// several successful polls in a row without it. Disabling the instance keeps the inventory and its history.
func TestInventoryFlapping(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a := e.adminClient()
	a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "acme", "name": "Acme"}, 201)
	raw, err := os.ReadFile("../../../extensions/redfish-bmc.yaml")
	if err != nil {
		t.Fatal(err)
	}
	man, err := extensions.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	m := extensions.NewManager(e.st, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), "http://127.0.0.1:1")
	inst := store.ExtensionInstance{ID: 4242, ExtensionID: man.ID, TenantSlug: "acme", Name: "bmc01"}
	bmc := extensions.Sample{Name: "redfish_manager_info", Value: 1, Labels: map[string]string{"manager": "1", "type": "BMC", "model": "14G Monolithic", "firmware": "7.00.00.171"}}
	bios := extensions.Sample{Name: "redfish_system_info", Value: 1, Labels: map[string]string{"system": "1", "model": "R640", "bios": "2.19.1"}}
	poll := func(samples ...extensions.Sample) {
		m.Record(ctx, man, inst, extensions.Result{Up: true, Samples: samples}, nil)
	}
	current := func() map[string]bool {
		items, err := e.st.ListInventory(ctx, store.InventoryQuery{Tenant: "acme", Host: "bmc01"})
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, it := range items {
			out[it.Component] = it.Current
		}
		return out
	}
	poll(bmc, bios)
	if c := current(); !c["BMC 1"] || !c["BIOS 1"] {
		t.Fatalf("first poll: %v", c)
	}
	// up, but without inventory metrics (optional request failed): nothing changes
	poll()
	poll()
	if c := current(); !c["BMC 1"] || !c["BIOS 1"] {
		t.Fatalf("after empty polls: %v", c)
	}
	// the BMC is missing three polls in a row: gone
	poll(bios)
	if c := current(); !c["BMC 1"] {
		t.Fatalf("gone after one poll: %v", c)
	}
	poll(bios)
	poll(bios)
	if c := current(); c["BMC 1"] || !c["BIOS 1"] {
		t.Fatalf("after three polls without the BMC: %v", c)
	}
	// back again
	poll(bmc, bios)
	if c := current(); !c["BMC 1"] || !c["BIOS 1"] {
		t.Fatalf("BMC back: %v", c)
	}
}
