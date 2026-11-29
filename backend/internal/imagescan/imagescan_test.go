// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package imagescan

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"ironwatch/internal/store"
)

// The fixtures in testdata are Trivy 0.58 reports (trivy image --format json --list-all-pkgs) and the CycloneDX
// document of trivy convert, shortened to a few findings; image names are neutral examples.
func read(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseReport(t *testing.T) {
	rep, err := ParseReport(read(t, "trivy-nginx.json"))
	if err != nil {
		t.Fatal(err)
	}
	if rep.ImageID != "sha256:a8758716bb6aa4d90071160d27028fe4eaee7ce8166221a97d30440c8eac2be6" || rep.OS != "debian 12.4" {
		t.Fatalf("metadata: %+v", rep)
	}
	want := []store.ImageVuln{
		{CVE: "CVE-2024-6387", Package: "openssh-client", Installed: "1:9.2p1-2+deb12u1", Fixed: "1:9.2p1-2+deb12u3", Severity: "high", Score: 8.1,
			Title: "openssh: regreSSHion - race condition in SSH allows RCE/DoS", Reference: "https://avd.aquasec.com/nvd/cve-2024-6387", Published: "2024-07-01"},
		// the NVD score wins over the vendor's; no fix yet
		{CVE: "CVE-2023-45853", Package: "zlib1g", Installed: "1:1.2.13.dfsg-1", Severity: "critical", Score: 9.8,
			Title: "zlib: integer overflow and resultant heap-based buffer overflow in zipOpenNewFileInZip4_6", Reference: "https://avd.aquasec.com/nvd/cve-2023-45853", Published: "2023-10-14"},
		// vendor score when the NVD has none
		{CVE: "CVE-2024-2511", Package: "libssl3", Installed: "3.0.11-1~deb12u2", Fixed: "3.0.13-1~deb12u1", Severity: "low", Score: 3.7,
			Title: "openssl: Unbounded memory growth with session handling in TLSv1.3", Reference: "https://avd.aquasec.com/nvd/cve-2024-2511", Published: "2024-04-08"},
		// distribution tracker IDs and UNKNOWN severity (pending, as in the security module)
		{CVE: "TEMP-0841856-B18BAF", Package: "bash", Installed: "5.2.15-2+b2", Severity: "pending",
			Title: "[Privilege escalation possible to other user than root]", Reference: "https://security-tracker.debian.org/tracker/TEMP-0841856-B18BAF"},
		// language packages name the file they were found in
		{CVE: "GHSA-qppj-fm5r-hxr3", Package: "golang.org/x/net (usr/local/bin/healthcheck)", Installed: "v0.17.0", Fixed: "0.23.0", Severity: "medium", Score: 5.3,
			Title: "HTTP/2 CONTINUATION flood in net/http", Reference: "https://github.com/advisories/GHSA-qppj-fm5r-hxr3", Published: "2024-04-03"},
	}
	if !reflect.DeepEqual(rep.Vulns, want) {
		t.Fatalf("vulns:\n got %+v\nwant %+v", rep.Vulns, want)
	}
}

func TestParseReportClean(t *testing.T) {
	rep, err := ParseReport(read(t, "trivy-alpine-clean.json"))
	if err != nil {
		t.Fatal(err)
	}
	if rep.OS != "alpine 3.22.2" || len(rep.Vulns) != 0 || rep.Vulns == nil {
		t.Fatalf("clean image: %+v", rep)
	}
}

func TestParseReportRejects(t *testing.T) {
	for name, data := range map[string]string{
		"filesystem": string(read(t, "trivy-filesystem.json")),
		"schema 1":   `{"SchemaVersion": 1, "Results": []}`,
		"no json":    `trivy: command not found`,
		"sarif":      `{"version": "2.1.0", "runs": []}`,
	} {
		if _, err := ParseReport([]byte(data)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseSBOM(t *testing.T) {
	n, err := ParseSBOM(read(t, "sbom-nginx.cdx.json"))
	if err != nil || n != 3 {
		t.Fatalf("components %d, %v", n, err)
	}
	if _, err := ParseSBOM(read(t, "trivy-nginx.json")); err == nil {
		t.Fatal("Trivy report accepted as SBOM")
	}
}

func TestParseInventory(t *testing.T) {
	f, err := os.Open(filepath.Join("testdata", "inventory.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	inv, err := ParseInventory(f)
	if err != nil {
		t.Fatal(err)
	}
	if inv.Status != "ok" || inv.TrivyVersion != "0.58.1" {
		t.Fatalf("header: %+v", inv)
	}
	want := []store.ImageInventory{
		{ImageID: "sha256:a8758716bb6aa4d90071160d27028fe4eaee7ce8166221a97d30440c8eac2be6", Tags: []string{"nginx:1.25.3", "nginx:latest"},
			Digests:    []string{"nginx@sha256:4c0fdaa8b6341bfdeca5f18f7837462c80cff90527ee35ef185571e1c327beac"},
			Containers: []store.ImageContainer{{Name: "proxy-old"}, {Name: "web", Running: true}}},
		{ImageID: "sha256:0f5e2b3c4d1a6978e8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3928170f6e5d4c3b2", Tags: []string{"registry.example.org/tools/backup:3.2"},
			Digests: []string{}, Containers: []store.ImageContainer{{Name: "backup"}}},
		{ImageID: "sha256:1111111111111111111111111111111111111111111111111111111111111111", Tags: []string{}, Digests: []string{}},
		{ImageID: "sha256:2222222222222222222222222222222222222222222222222222222222222222", Tags: []string{}, Digests: []string{}},
	}
	if !reflect.DeepEqual(inv.Images, want) {
		t.Fatalf("images:\n got %+v\nwant %+v", inv.Images, want)
	}

	inv, err = ParseInventory(strings.NewReader("status trivy_missing\nimage sha256:1111111111111111111111111111111111111111111111111111111111111111 app:1 -\n"))
	if err != nil || inv.Status != store.ImageScanTrivyMissing || len(inv.Images) != 1 {
		t.Fatalf("trivy missing: %+v %v", inv, err)
	}
	if _, err := ParseInventory(strings.NewReader("status maybe\n")); err == nil {
		t.Fatal("unknown status accepted")
	}
}
