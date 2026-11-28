// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package agentcfg

import (
	"slices"
	"strings"
	"testing"

	"ironwatch/internal/store"
)

// The server role modules point the Windows exporter's textfile collector at the directory of the scheduled task
// "Ironwatch server roles" and name the assigned roles in a comment, which the task reads; the DNS and DHCP servers'
// own collectors come along.
func TestServerRoleModules(t *testing.T) {
	win := Target{Kind: KindServer, AgentID: "dc01", Site: "hq", OS: "windows", MetricsURL: "http://x/m", LogsURL: "http://x/l", Token: "iw_abc"}
	c := Generate(win).Content
	if strings.Contains(c, "textfile") || strings.Contains(c, ServerRolesMarker) {
		t.Error("textfile collector without a module")
	}

	win.Modules = []Module{{Key: "h", Type: ModHyperV}, {Key: "a", Type: ModADDS}, {Key: "a2", Type: ModADDS}}
	c = Generate(win).Content
	want := "  textfile {\n    // ironwatch-roles: adds hyperv\n    directories = [\"C:/ProgramData/Ironwatch/roles\"]\n  }\n}"
	if !strings.Contains(c, want) {
		t.Errorf("textfile block missing in\n%s", c)
	}
	if !strings.Contains(c, `"system", "textfile"]`) || strings.Contains(c, `"dns"`) || strings.Contains(c, `"dhcp"`) {
		t.Errorf("collectors: %s", c)
	}
	// the disk health task looks for Ironwatch/textfile: the roles alone must not switch it on
	if strings.Contains(c, "Ironwatch/textfile") {
		t.Error("server roles switch on the disk health task")
	}

	win.Modules = []Module{{Key: "d", Type: ModWinDHCP}, {Key: "z", Type: ModDiskHealth}, {Key: "n", Type: ModWinDNS}}
	c = Generate(win).Content
	for _, w := range []string{
		`"system", "dns", "dhcp", "textfile"]`,
		"    // ironwatch-roles: windns windhcp\n    directories = [\"C:/ProgramData/Ironwatch/textfile\", \"C:/ProgramData/Ironwatch/roles\"]\n",
	} {
		if !strings.Contains(c, w) {
			t.Errorf("misses %q in\n%s", w, c)
		}
	}

	// Linux: the roles do not exist there
	lin := win
	lin.OS = "linux"
	lin.Modules = []Module{{Key: "h", Type: ModHyperV}}
	if c := Generate(lin).Content; strings.Contains(c, "textfile") || strings.Contains(c, ServerRolesMarker) {
		t.Error("linux: server roles configured")
	}
	for _, typ := range []string{ModADDS, ModWinDNS, ModWinDHCP, ModHyperV} {
		if !slices.Contains(ModuleTypes, typ) || !IsServerRole(typ) || NeedsSecret(typ) || OptionalSecret(typ) {
			t.Errorf("%s: a module type without a connection", typ)
		}
	}
	if IsServerRole(ModDiskHealth) || IsServerRole(ModIIS) {
		t.Error("not server roles")
	}
}

// Each role is suggested only on Windows and only where the updater found it installed.
func TestServerRoleDiscovery(t *testing.T) {
	a := store.Agent{OS: "windows", Discovered: ParseFound("adds,windns,hyperv,unknown")}
	got := map[string]string{}
	for _, s := range Suggestions(a, nil) {
		got[s.Key] = s.Module
		if s.NeedsDSN || s.NeedsAccess {
			t.Errorf("%+v", s)
		}
	}
	if got["adds"] != ModADDS || got["windns"] != ModWinDNS || got["hyperv"] != ModHyperV || got["windhcp"] != "" {
		t.Errorf("suggestions: %v", got)
	}
	// covered by a profile: no longer suggested; the other roles stay
	s := Suggestions(a, []Module{{Type: ModADDS}})
	if slices.ContainsFunc(s, func(x Suggestion) bool { return x.Key == "adds" }) || !slices.ContainsFunc(s, func(x Suggestion) bool { return x.Key == "hyperv" }) {
		t.Errorf("covered: %+v", s)
	}
	a.OS = "linux"
	if s := Suggestions(a, nil); len(s) != 0 {
		t.Errorf("linux: %+v", s)
	}
}
