// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestInventoryItems(t *testing.T) {
	raw, err := os.ReadFile("../../../extensions/redfish-bmc.yaml")
	if err != nil {
		t.Fatal(err)
	}
	man, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	samples := []Sample{
		{Name: "redfish_manager_info", Value: 1, Labels: map[string]string{"manager": "iDRAC.Embedded.1", "type": "BMC", "model": "14G Monolithic", "firmware": "7.00.00.171"}},
		{Name: "redfish_system_info", Value: 1, Labels: map[string]string{"system": "System.Embedded.1", "manufacturer": "Dell Inc.", "model": "PowerEdge R640",
			"serial": "ABC1234", "bios": "2.19.1"}},
		// a manager without firmware version: no item
		{Name: "redfish_manager_info", Value: 1, Labels: map[string]string{"manager": "2", "type": "EnclosureManager"}},
		{Name: "redfish_psu_health", Value: 0, Labels: map[string]string{"psu": "1"}},
	}
	items := InventoryItems(man.Device, samples)
	if len(items) != 2 {
		t.Fatalf("%d items: %+v", len(items), items)
	}
	bios, bmc := items[0], items[1] // ordered by component
	if bmc.Kind != "bmc" || bmc.Component != "BMC iDRAC.Embedded.1" || bmc.Model != "14G Monolithic" || bmc.Version != "7.00.00.171" || bmc.Vendor != "" {
		t.Errorf("BMC item: %+v", bmc)
	}
	if bios.Kind != "bios" || bios.Component != "BIOS System.Embedded.1" || bios.Vendor != "Dell Inc." || bios.Serial != "ABC1234" || bios.Version != "2.19.1" {
		t.Errorf("BIOS item: %+v", bios)
	}
}

func TestInventoryTemplates(t *testing.T) {
	d := &Device{Inventory: []Inventory{{Metric: "x_info", Kind: "firmware", Where: map[string]string{"type": "BMC|Switch"},
		Component: "{unit}", Vendor: "ACME", Product: "{product} firmware", Version: "{fw}", CPE: "cpe:2.3:o:acme:{cpe}"}}}
	items := InventoryItems(d, []Sample{
		{Name: "x_info", Labels: map[string]string{"type": "BMC", "unit": "1", "product": "Line\nX", "fw": " 1.2 ", "cpe": "fw_x"}},
		{Name: "x_info", Labels: map[string]string{"type": "PSU", "unit": "2", "fw": "9"}},
		// a label that would break the CPE is dropped: the curated mapping decides then
		{Name: "x_info", Labels: map[string]string{"type": "Switch", "unit": "3", "fw": "2.0", "cpe": "a:b:c"}},
		// same component twice: the first wins
		{Name: "x_info", Labels: map[string]string{"type": "BMC", "unit": "1", "fw": "3.0"}},
	})
	if len(items) != 2 {
		t.Fatalf("%+v", items)
	}
	if it := items[0]; it.Component != "1" || it.Product != "Line X firmware" || it.Version != "1.2" || it.CPE != "cpe:2.3:o:acme:fw_x" || it.Vendor != "ACME" {
		t.Errorf("%+v", it)
	}
	if it := items[1]; it.Component != "3" || it.CPE != "" {
		t.Errorf("%+v", it)
	}
}

func TestInventoryValidation(t *testing.T) {
	base := `ironwatch: 1
id: inv-test
version: 1.0.0
name: Test
device:
  class: network
  collect:
    requests:
      - {id: a, url: "https://example.org", format: json, metrics: [{name: x_info, const: 1, labels: {fw: version}}]}
  inventory:
`
	for _, bad := range []string{
		`    - {metric: x_info}`,                                                // version missing
		`    - {metric: "x info", version: "{fw}"}`,                             // metric name
		`    - {metric: x_info, version: "{fw}", kind: toaster}`,                // kind
		`    - {metric: x_info, version: "{fw}", cpe: "cpe:2.3:o:acme:fw:1.0"}`, // CPE with version
		`    - {metric: x_info, version: "{fw}", where: {type: "("}}`,           // regex
		`    - {metric: x_info, version: "{fw}", versionPattern: "("}`,          // version regex
	} {
		if _, err := Parse([]byte(base + bad + "\n")); err == nil || !strings.Contains(err.Error(), "inventory") {
			t.Errorf("accepted %s (%v)", bad, err)
		}
	}
	man, err := Parse([]byte(base + `    - {metric: x_info, version: "{fw}", cpe: 'cpe:2.3:o:acme:fritz\!os'}` + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if man.Device.Inventory[0].Kind != "firmware" {
		t.Errorf("default kind %q", man.Device.Inventory[0].Kind)
	}
}

// Every inventory entry of the shipped packages names a metric the package collects, and every label its templates
// use is one the metric has.
func TestPackageInventories(t *testing.T) {
	files, _ := filepath.Glob("../../../extensions/*.yaml")
	n := 0
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		man, err := Parse(raw)
		if err != nil || man.Device == nil {
			continue
		}
		labels := map[string]map[string]bool{}
		for _, r := range man.Device.Collect.Requests {
			for _, m := range r.Metrics {
				if labels[m.Name] == nil {
					labels[m.Name] = map[string]bool{}
				}
				for k := range m.Labels {
					labels[m.Name][k] = true
				}
			}
		}
		for _, in := range man.Device.Inventory {
			n++
			have, ok := labels[in.Metric]
			if !ok {
				t.Errorf("%s: inventory metric %s is not collected", filepath.Base(f), in.Metric)
				continue
			}
			for _, tpl := range []string{in.Component, in.Vendor, in.Product, in.Model, in.Version, in.Serial, in.Hardware, in.CPE} {
				for _, m := range inventoryField.FindAllStringSubmatch(tpl, -1) {
					if !have[m[1]] {
						t.Errorf("%s: inventory of %s uses label %s the metric does not have", filepath.Base(f), in.Metric, m[1])
					}
				}
			}
		}
	}
	if n < 15 {
		t.Errorf("only %d inventory entries in the shipped packages", n)
	}
}

// pfSense: only the release with its patch level is stored, not the whole sysDescr (a new host name is no firmware
// change).
func TestPfSenseInventory(t *testing.T) {
	raw, err := os.ReadFile("../../../extensions/pfsense.yaml")
	if err != nil {
		t.Fatal(err)
	}
	man, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	for descr, want := range map[string]string{
		"pfSense fw.example.org 2.4.4-RELEASE-p3 FreeBSD 11.2-RELEASE-p10 amd64": "2.4.4-RELEASE-p3",
		"pfSense gw2.example.org 2.7.2-RELEASE FreeBSD 14.0-CURRENT amd64":       "2.7.2-RELEASE",
		"pfSense fw.example.org 24.03-RELEASE-p1 FreeBSD 15.0-CURRENT amd64":     "24.03-RELEASE-p1",
		"something else": "",
	} {
		items := InventoryItems(man.Device, []Sample{{Name: "pfsense_info", Value: 1, Labels: map[string]string{"description": descr}}})
		got := ""
		if len(items) == 1 {
			got = items[0].Version
		}
		if got != want {
			t.Errorf("%q: version %q, want %q", descr, got, want)
		}
	}
}

func TestFillRuneBoundary(t *testing.T) {
	s := fill("{x}", map[string]string{"x": "a" + strings.Repeat("ü", 150)})
	if len(s) > 200 || !utf8.ValidString(s) {
		t.Errorf("%d bytes, valid %v", len(s), utf8.ValidString(s))
	}
}
