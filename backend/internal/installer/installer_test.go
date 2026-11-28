// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package installer

import (
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// The base URL comes from the request (Host / X-Forwarded-Host) and is written into scripts that run
// as root or SYSTEM: anything a shell or PowerShell would evaluate must be refused.
func TestRenderRejectsUnsafeBaseURL(t *testing.T) {
	for _, u := range []string{
		"http://ironwatch.example:8080",
		"https://example.com/ironwatch",
		"http://10.0.0.5",
		"http://[2001:db8::1]:8080/a/b",
	} {
		out, ok := Render("linux.sh", u, Options{})
		if !ok || !strings.Contains(string(out), `URL="`+u+`"`) {
			t.Errorf("%s: rejected or not rendered", u)
		}
	}
	for _, u := range []string{
		"http://x$(id)",
		"http://x`id`",
		`http://x"; rm -rf /; "`,
		"http://example.com/$(whoami)",
		"http://ex ample.com",
		"ftp://example.com",
		"http://example.com\nfoo",
	} {
		for name := range Files {
			if _, ok := Render(name, u, Options{}); ok {
				t.Errorf("%s rendered with %q", name, u)
			}
		}
	}
}

// The enrollment password is a parameter of the command, never part of the public script; the agent joins the
// Wazuh group Ironwatch names for the token.
func TestInstallersPassWazuhEnrollment(t *testing.T) {
	for name, want := range map[string][]string{
		"linux.sh":    {`WAZUH_REGISTRATION_PASSWORD="$WAZUH_PASSWORD"`, `WAZUH_AGENT_GROUP="$WAZUH_GROUP"`, `IRONWATCH_WAZUH_PASSWORD`, `/agent/wazuh`},
		"windows.ps1": {`"WAZUH_REGISTRATION_PASSWORD=$WazuhPassword"`, `"WAZUH_AGENT_GROUP=$WazuhGroup"`, `[string] $WazuhPassword`, `/agent/wazuh`},
	} {
		out, ok := Render(name, "http://ironwatch.example:8080", Options{Wazuh: true})
		if !ok {
			t.Fatal(name)
		}
		for _, w := range want {
			if !strings.Contains(string(out), w) {
				t.Errorf("%s misses %s", name, w)
			}
		}
	}
}

// linux.sh trusts the repository signing keys of Grafana and Wazuh only with the pinned fingerprints.
func TestLinuxRepositoryKeysPinned(t *testing.T) {
	out, _ := Render("linux.sh", "http://ironwatch.example:8080", Options{Wazuh: true})
	s := string(out)
	for _, want := range []string{
		`GRAFANA_KEY_FPR="B53AE77BADB630A683046005963FA27710458545"`,
		`WAZUH_KEY_FPR="0DCFCA5547B19D2A6099506096B3EE5F29111145"`,
		`install_key https://apt.grafana.com/gpg.key "$GRAFANA_KEY_FPR" /etc/apt/keyrings/grafana.gpg`,
		`install_key https://packages.wazuh.com/key/GPG-KEY-WAZUH "$WAZUH_KEY_FPR" /etc/apt/keyrings/wazuh.gpg`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("linux.sh misses %s", want)
		}
	}
	if regexp.MustCompile(`curl[^\n]*\|\s*gpg`).MatchString(s) {
		t.Error("linux.sh pipes a downloaded key into gpg without checking its fingerprint")
	}
}

// Reverse proxies running in a container have no files or binaries on the host; the updater finds them by the
// process name in /proc, which shows container processes too.
func TestLinuxDetectsRunningProxies(t *testing.T) {
	out, _ := Render("linux.sh", "http://ironwatch.example:8080", Options{})
	s := string(out)
	var helper string
	for _, l := range strings.Split(s, "\n") {
		if strings.HasPrefix(l, "running() ") {
			helper = l
		}
	}
	if helper == "" {
		t.Fatal("linux.sh has no running() helper")
	}
	for _, want := range []string{
		"|| running haproxy; } && add haproxy",
		"|| running traefik; } && add traefik",
		"|| { running caddy && ! running ironwatch-core; }; } && add caddy", // not Ironwatch's own gateway
	} {
		if !strings.Contains(s, want) {
			t.Errorf("linux.sh misses %s", want)
		}
	}
	if _, err := os.Stat("/proc/self/comm"); err != nil {
		t.Skip("no /proc")
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	// the shell running the helper is itself a process named "sh"
	if err := exec.Command(sh, "-c", helper+"\nrunning sh").Run(); err != nil {
		t.Errorf("running sh: %v", err)
	}
	if err := exec.Command(sh, "-c", helper+"\nrunning no-such-proxy").Run(); err == nil {
		t.Error("running no-such-proxy succeeded")
	}
}
