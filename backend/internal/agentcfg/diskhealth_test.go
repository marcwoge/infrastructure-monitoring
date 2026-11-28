// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package agentcfg

import (
	"slices"
	"strings"
	"testing"

	"ironwatch/internal/store"
)

// The disk health module only points the host exporter's textfile collector at the directory the installers' helper
// writes to; the helper itself collects only while the configuration names that directory.
func TestDiskHealthModule(t *testing.T) {
	base := Target{Kind: KindServer, AgentID: "nas1", Site: "hq", MetricsURL: "http://x/m", LogsURL: "http://x/l", Token: "iw_abc"}

	lin := base
	lin.OS = "linux"
	if c := Generate(lin).Content; strings.Contains(c, "textfile") {
		t.Error("textfile collector without the module")
	}
	lin.Modules = []Module{{Key: "d", Type: ModDiskHealth}}
	c := Generate(lin).Content
	want := `  systemd {
    unit_include = ".+\\.service"
  }

  textfile {
    directory = "/var/lib/ironwatch/textfile"
  }
}
`
	if !strings.Contains(c, want) {
		t.Errorf("linux: textfile block missing in\n%s", c)
	}
	if strings.Count(c, `prometheus.exporter.unix "`) != 1 {
		t.Error("the values belong to the host exporter, not to a second one")
	}

	win := base
	win.OS = "windows"
	if c := Generate(win).Content; strings.Contains(c, "textfile") {
		t.Error("windows: textfile collector without the module")
	}
	win.Modules = []Module{{Key: "d", Type: ModDiskHealth}}
	c = Generate(win).Content
	for _, w := range []string{`"system", "textfile"]`, "  textfile {\n    directories = [\"C:/ProgramData/Ironwatch/textfile\"]\n  }\n}"} {
		if !strings.Contains(c, w) {
			t.Errorf("windows misses %q in\n%s", w, c)
		}
	}
	// the helpers look for these strings in the fetched configuration
	if !strings.Contains(c, "Ironwatch/textfile") || !strings.Contains(Generate(lin).Content, DiskHealthDir["linux"]) {
		t.Error("helper markers missing")
	}
	if !slices.Contains(ModuleTypes, ModDiskHealth) || NeedsSecret(ModDiskHealth) || OptionalSecret(ModDiskHealth) {
		t.Error("disk health is a module type without a connection")
	}
}

// Linux (smartctl, arrays, pools) and Windows (disks, Storage Spaces) report the same key; one suggestion per system.
func TestDiskHealthDiscovery(t *testing.T) {
	for _, os := range []string{"linux", "windows"} {
		a := store.Agent{OS: os, Discovered: ParseFound("disks,redis")}
		s := Suggestions(a, nil)
		i := slices.IndexFunc(s, func(x Suggestion) bool { return x.Key == "disks" })
		if i < 0 || s[i].Module != ModDiskHealth || s[i].NeedsDSN || s[i].NeedsAccess {
			t.Errorf("%s: %+v", os, s)
		}
		if got := Suggestions(a, []Module{{Type: ModDiskHealth}}); slices.ContainsFunc(got, func(x Suggestion) bool { return x.Key == "disks" }) {
			t.Errorf("%s: suggested although covered", os)
		}
	}
}
