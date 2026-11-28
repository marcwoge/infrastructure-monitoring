// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package installer

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var placeholder = regexp.MustCompile(`@[A-Z][A-Z0-9_]+@`)

// The Windows installer runs the Alloy installer and the Wazuh MSI only if their SHA-256 matches the sums
// pinned for exactly the versions it downloads: bumping a version without adding the new sums fails here.
func TestPinnedInstallerSums(t *testing.T) {
	for _, k := range []struct{ file, version string }{
		{"alloy-installer-windows-amd64.exe.zip", AlloyVersion},
		{"alloy-installer-windows-amd64.exe", AlloyVersion},
		{"wazuh-agent.msi", WazuhVersion},
	} {
		if !hexSHA256.MatchString(pinned(k.file, k.version)) {
			t.Errorf("no SHA-256 pinned for %s %s (see the comment on AlloyVersion)", k.file, k.version)
		}
	}
	out, ok := Render("windows.ps1", "https://ironwatch.example", Options{Wazuh: true})
	if !ok {
		t.Fatal("not rendered")
	}
	s := string(out)
	for _, want := range []string{
		`$AlloyZipSha256 = "` + pinned("alloy-installer-windows-amd64.exe.zip", AlloyVersion) + `"`,
		`$AlloyExeSha256 = "` + pinned("alloy-installer-windows-amd64.exe", AlloyVersion) + `"`,
		`$WazuhMsiSha256 = "` + pinned("wazuh-agent.msi", WazuhVersion) + `"`,
		`Assert-Installer $zip $AlloyZipSha256`,
		`Assert-Installer $alloyExe $AlloyExeSha256`,
		`Assert-Installer $msi $WazuhMsiSha256`,
		`Get-FileHash -Algorithm SHA256`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("windows.ps1 misses %s", want)
		}
	}
	// the checks come before the installers are started
	if strings.Index(s, "Assert-Installer $alloyExe") > strings.Index(s, "Start-Process -FilePath $alloyExe") ||
		strings.Index(s, "Assert-Installer $msi") > strings.Index(s, "Start-Process msiexec.exe") ||
		strings.Index(s, "Assert-Installer $zip") > strings.Index(s, "Expand-Archive") {
		t.Error("installer used before its checksum is verified")
	}
}

// The stack (alloy, collector) runs the same Alloy as the agents: a version bump in docker-compose.yml alone
// (e.g. by Dependabot) fails here until AlloyVersion and its pinned sums follow.
func TestComposeAlloyVersion(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", "docker-compose.yml"))
	if err != nil {
		t.Skip("deploy/docker-compose.yml not available:", err)
	}
	images := regexp.MustCompile(`image:\s*grafana/alloy:(\S+)`).FindAllStringSubmatch(string(raw), -1)
	if len(images) == 0 {
		t.Fatal("no grafana/alloy image in docker-compose.yml")
	}
	for _, m := range images {
		if m[1] != "v"+AlloyVersion {
			t.Errorf("docker-compose.yml uses grafana/alloy:%s, the agent installers Alloy %s", m[1], AlloyVersion)
		}
	}
}

// collector.sh and watchdog.sh carry the SHA-256 of the binaries Ironwatch serves; malformed sums are dropped
// (the script then does not install the binary).
func TestRenderBinarySums(t *testing.T) {
	amd := strings.Repeat("ab", 32)
	for _, name := range []string{"collector.sh", "watchdog.sh"} {
		out, ok := Render(name, "https://ironwatch.example", Options{BinarySHA256: map[string]string{"amd64": strings.ToUpper(amd), "arm64": "$(id)"}})
		if !ok {
			t.Fatal(name)
		}
		s := string(out)
		if !strings.Contains(s, `_SHA256_amd64="`+amd+`"`) || !strings.Contains(s, `_SHA256_arm64=""`) {
			t.Errorf("%s: sums not rendered", name)
		}
		if !strings.Contains(s, `sha256_ok "$DIR/ironwatch-`) {
			t.Errorf("%s: download not verified", name)
		}
	}
	for name := range Files {
		out, _ := Render(name, "http://203.0.113.5:8080", Options{Wazuh: true})
		if p := placeholder.FindString(string(out)); p != "" {
			t.Errorf("%s: placeholder %s left", name, p)
		}
	}
}

func TestPlainHTTPPublic(t *testing.T) {
	for u, want := range map[string]bool{
		"http://203.0.113.5:8080":          true,
		"http://ironwatch.example.com":     true,
		"http://[2001:db8::1]:8080":        true,
		"https://203.0.113.5":              false,
		"https://ironwatch.example.com/iw": false,
		"http://10.0.0.5:8080":             false,
		"http://192.168.1.10":              false,
		"http://172.16.4.2":                false,
		"http://100.100.1.1":               false, // CGNAT / Tailscale
		"http://127.0.0.1:8080":            false,
		"http://169.254.10.1":              false,
		"http://[fd00::1]:8080":            false,
		"http://[fe80::1]":                 false,
		"http://[::1]:8080":                false,
		"http://localhost:8080":            false,
		"http://ironwatch:8080":            false,
		"http://ironwatch.lan":             false,
		"http://mon.corp.internal":         false,
		"http://nas.home.arpa":             false,
		"http://ironwatch.local.":          false,
	} {
		if got := PlainHTTPPublic(u); got != want {
			t.Errorf("%s: %v, want %v", u, got, want)
		}
	}
	warns := func(s string) bool { return strings.Contains(s, `"1" -eq "1"`) || strings.Contains(s, `"1" == 1`) }
	for name := range Files {
		pub, _ := Render(name, "http://203.0.113.5:8080", Options{})
		priv, _ := Render(name, "http://10.0.0.5:8080", Options{})
		if !warns(string(pub)) {
			t.Errorf("%s: no warning for a public http:// address", name)
		}
		if warns(string(priv)) {
			t.Errorf("%s: warning for a private address", name)
		}
	}
}
