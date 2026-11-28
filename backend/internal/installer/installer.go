// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

// Package installer serves the agent installers with the server address filled in,
// so a system is connected with a single command.
package installer

import (
	"embed"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
)

//go:embed scripts/*
var scripts embed.FS

// Versions installed by the scripts (kept in sync with the stack).
//
// windows.ps1 downloads the Alloy installer and the Wazuh MSI of exactly these versions and refuses to run
// them unless their SHA-256 matches the sums pinned in pinnedSHA256. When bumping a version, add the sums of
// the new files there (TestPinnedInstallerSums fails until they exist):
//
//	curl -fsSL https://github.com/grafana/alloy/releases/download/vX.Y.Z/SHA256SUMS | grep windows-amd64
//	  (alloy-installer-windows-amd64.exe.zip and alloy-installer-windows-amd64.exe)
//	curl -fsSL https://packages.wazuh.com/4.x/windows/wazuh-agent-X.Y.Z-1.msi | sha256sum
//
// Wazuh publishes no checksum list: download the MSI on a trusted system, check its Authenticode signature
// (Get-AuthenticodeSignature: Valid, signer "Wazuh, Inc") and pin its sum. The Linux installer uses the signed
// apt repositories of Grafana and Wazuh instead (signed-by), trusting their signing keys only with the
// fingerprints pinned in linux.sh (GRAFANA_KEY_FPR, WAZUH_KEY_FPR).
const (
	AlloyVersion = "1.22.0"
	WazuhVersion = "4.14.10"
)

// pinnedSHA256 holds the SHA-256 of the third-party installers, keyed by "file@version".
var pinnedSHA256 = map[string]string{
	"alloy-installer-windows-amd64.exe.zip@1.22.0": "b3de884e65e8400cef1ee3079e99c6f2c125745723b40cb33236c63dd8029252",
	"alloy-installer-windows-amd64.exe@1.22.0":     "83dd891780648dc3aee24b1f0c308a84c549b33c85cd2a805f1dc07e22a1024e",
	"wazuh-agent.msi@4.14.10":                      "446bd5434a463f64c498f31240caabbb654091ea461131a31e71821a0261e823",
}

// pinned returns the pinned SHA-256 of file in the given version ("" if none is pinned).
func pinned(file, version string) string { return pinnedSHA256[file+"@"+version] }

// Files that can be downloaded and their content types.
var Files = map[string]string{
	"linux.sh":     "text/x-shellscript; charset=utf-8",
	"windows.ps1":  "text/plain; charset=utf-8",
	"collector.sh": "text/x-shellscript; charset=utf-8",
	"watchdog.sh":  "text/x-shellscript; charset=utf-8",
}

// validBaseURL is scheme, host name or IP literal, optional port and path prefix – nothing a shell or
// PowerShell would interpret inside a double-quoted string ($, `, ", \, parentheses …).
var validBaseURL = regexp.MustCompile(`^https?://([A-Za-z0-9]([A-Za-z0-9.-]{0,252})?|\[[0-9A-Fa-f:.]{2,45}\])(:[0-9]{1,5})?(/[A-Za-z0-9._~-]+)*/?$`)

// ValidBaseURL reports whether baseURL may be written into an installer. The address comes from the
// request (Host / X-Forwarded-Host), so it is checked before it ends up in a script run as root.
func ValidBaseURL(baseURL string) bool { return validBaseURL.MatchString(baseURL) }

// Options for rendering an installer.
type Options struct {
	// Wazuh: the security module is enabled, the agent installers set up the Wazuh agent by default.
	Wazuh bool
	// BinarySHA256 holds the SHA-256 (hex) of the binary the script downloads from Ironwatch, by architecture
	// ("amd64", "arm64"): the runner for collector.sh, the watchdog for watchdog.sh. The scripts refuse a
	// download whose sum differs; without a sum for the architecture they do not install the binary.
	BinarySHA256 map[string]string
}

var hexSHA256 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// sum returns the checksum for arch if it is well-formed ("" otherwise: the script then skips the binary).
func (o Options) sum(arch string) string {
	if v := strings.ToLower(o.BinarySHA256[arch]); hexSHA256.MatchString(v) {
		return v
	}
	return ""
}

// privateSuffixes are DNS names that only resolve inside a network.
var privateSuffixes = []string{".local", ".lan", ".internal", ".intranet", ".home.arpa", ".localhost", ".localdomain", ".corp", ".home"}

// cgnat is the shared address space (RFC 6598), used by carrier NAT and VPNs such as Tailscale.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// PlainHTTPPublic reports whether baseURL uses plain http:// with an address that is not obviously private
// (loopback, private or link-local IP, single-label name or a local-only suffix such as .lan or .internal).
// Installers, agent tokens and the watchdog configuration would then travel unencrypted over networks
// Ironwatch does not control. Names are not resolved: a public-looking name is reported even if it points
// to a private address internally.
func PlainHTTPPublic(baseURL string) bool {
	u, err := url.Parse(baseURL)
	if err != nil || !strings.EqualFold(u.Scheme, "http") {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return false
	}
	if a, err := netip.ParseAddr(host); err == nil {
		a = a.Unmap()
		return !(a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsUnspecified() || cgnat.Contains(a))
	}
	if host == "localhost" || !strings.Contains(host, ".") {
		return false
	}
	for _, s := range privateSuffixes {
		if strings.HasSuffix(host, s) {
			return false
		}
	}
	return true
}

// Render returns an installer for the given public base URL (e.g. http://ironwatch.example:8080).
func Render(name, baseURL string, opt Options) ([]byte, bool) {
	if _, ok := Files[name]; !ok || !ValidBaseURL(baseURL) {
		return nil, false
	}
	raw, err := scripts.ReadFile("scripts/" + name)
	if err != nil {
		return nil, false
	}
	manager := ""
	if u, err := url.Parse(baseURL); err == nil {
		manager = u.Hostname()
		if ip := net.ParseIP(manager); ip != nil && ip.IsLoopback() {
			manager = "" // a loopback address is useless for remote agents
		}
	}
	wazuhDefault := "0"
	if opt.Wazuh && manager != "" {
		wazuhDefault = "1"
	}
	plain := "0"
	if PlainHTTPPublic(baseURL) {
		plain = "1"
	}
	out := strings.NewReplacer(
		"@URL@", strings.TrimRight(baseURL, "/"),
		"@WAZUH_MANAGER@", manager,
		"@WAZUH_DEFAULT@", wazuhDefault,
		"@ALLOY_VERSION@", AlloyVersion,
		"@WAZUH_VERSION@", WazuhVersion,
		"@ALLOY_ZIP_SHA256@", pinned("alloy-installer-windows-amd64.exe.zip", AlloyVersion),
		"@ALLOY_EXE_SHA256@", pinned("alloy-installer-windows-amd64.exe", AlloyVersion),
		"@WAZUH_MSI_SHA256@", pinned("wazuh-agent.msi", WazuhVersion),
		"@SHA256_AMD64@", opt.sum("amd64"),
		"@SHA256_ARM64@", opt.sum("arm64"),
		"@PLAIN_HTTP@", plain,
	).Replace(string(raw))
	return []byte(out), true
}
