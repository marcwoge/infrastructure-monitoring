// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package agentcfg

import (
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The image scan module only adds a marker line with the rescan interval: the installer's root helper scans while
// the fetched configuration carries it. Windows has no helper.
func TestImageScanModule(t *testing.T) {
	lin := Target{Kind: KindServer, AgentID: "docker01", OS: "linux", MetricsURL: "http://x/m", LogsURL: "http://x/l", Token: "iw_abc"}
	if strings.Contains(Generate(lin).Content, ImageScanMarker) {
		t.Fatal("marker without the module")
	}
	for _, c := range []struct{ hours, want int }{{0, 24}, {12, 12}, {168, 168}, {500, 24}, {-1, 24}} {
		lin.Modules = []Module{{Key: "i", Type: ModImageScan, ScanHours: c.hours}}
		if got := Generate(lin).Content; !strings.Contains(got, "\n"+ImageScanMarker+" "+strconv.Itoa(c.want)+"h\n") {
			t.Errorf("hours %d: marker for %dh missing in\n%s", c.hours, c.want, got)
		}
	}
	win := lin
	win.OS = "windows"
	if strings.Contains(Generate(win).Content, ImageScanMarker) {
		t.Error("windows has no image scan helper")
	}
	if !slices.Contains(ModuleTypes, ModImageScan) || NeedsSecret(ModImageScan) || OptionalSecret(ModImageScan) {
		t.Error("image scanning is a module type without a connection")
	}
	if s, ok := LookupService("trivy"); !ok || s.Module != ModImageScan || s.OS != "linux" {
		t.Error("trivy is not detected")
	}
}
