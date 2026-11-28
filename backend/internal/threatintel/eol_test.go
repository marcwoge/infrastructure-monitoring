// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package threatintel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"
)

// EOLFixture is a small endoflife.date data set.
const EOLFixture = `{"schema_version":"1.2.0","generated_at":"2026-11-23T03:00:00+00:00","total":8,"result":[
 {"name":"debian","label":"Debian","category":"os","releases":[
  {"name":"13","label":"13 (Trixie)","isLts":false,"isEol":false,"eolFrom":"2030-06-30","latest":{"name":"13.7"}},
  {"name":"12","label":"12 (Bookworm)","isLts":false,"isEol":false,"eolFrom":"2028-06-30","latest":{"name":"12.15"}},
  {"name":"11","label":"11 (Bullseye)","isLts":false,"isEol":true,"eolFrom":"2026-08-31","latest":{"name":"11.11"}}]},
 {"name":"ubuntu","label":"Ubuntu","category":"os","releases":[
  {"name":"24.04","label":"24.04 (LTS)","isLts":true,"isEol":false,"eolFrom":"2029-05-31","latest":{"name":"24.04.3"}}]},
 {"name":"windows","label":"Microsoft Windows","category":"os","releases":[
  {"name":"11-25h2-e","label":"11 25H2 (E)","isEol":false,"eolFrom":"2028-10-10","latest":{"name":"10.0.26200"}},
  {"name":"11-25h2-w","label":"11 25H2 (W)","isEol":false,"eolFrom":"2027-10-12","latest":{"name":"10.0.26200"}},
  {"name":"11-24h2-e-lts","label":"11 24H2 (E) (LTS)","isEol":false,"eolFrom":"2029-10-09","latest":{"name":"10.0.26100"}},
  {"name":"11-24h2-w","label":"11 24H2 (W)","isEol":true,"eolFrom":"2026-10-13","latest":{"name":"10.0.26100"}},
  {"name":"10-22h2","label":"10 22H2","isEol":true,"eolFrom":"2025-10-14","latest":{"name":"10.0.19045"}}]},
 {"name":"windows-server","label":"Microsoft Windows Server","category":"os","releases":[
  {"name":"2022","label":"Windows Server 2022 (LTSC)","isLts":true,"isEol":false,"eolFrom":"2031-10-14","latest":{"name":"10.0.20348"}}]},
 {"name":"dotnet","label":".NET","category":"framework","releases":[
  {"name":"8","label":"8 (LTS)","isLts":true,"isEol":false,"eolFrom":"2027-02-10","latest":{"name":"8.0.27"}},
  {"name":"6","label":"6 (LTS)","isLts":true,"isEol":true,"eolFrom":"2024-11-12","latest":{"name":"6.0.36"}}]},
 {"name":"proxmox-ve","label":"Proxmox VE","category":"os","releases":[
  {"name":"9","label":"9","isEol":false,"eolFrom":null,"latest":{"name":"9.2"}}]},
 {"name":"docker-engine","label":"Docker Engine","category":"server-app","releases":[
  {"name":"29.1","label":"29.1","isEol":false,"eolFrom":"2027-01-15","latest":{"name":"29.1.4"}}]},
 {"name":"ignored-product","label":"Ignored","category":"app","releases":[{"name":"1","label":"1","isEol":true,"eolFrom":"2020-01-01"}]}]}`

func eolStore(t *testing.T) *Store {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(EOLFixture)) }))
	t.Cleanup(srv.Close)
	s := New()
	s.EOLURL = srv.URL
	l, date, err := s.loadEOL(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if date != "2026-11-23" || len(l) != 7 {
		t.Fatalf("loaded %d products, date %q", len(l), date)
	}
	s.eol = l
	return s
}

var testNow = time.Date(2026, 11, 23, 15, 0, 0, 0, time.UTC)

func TestOSLifecycle(t *testing.T) {
	s := eolStore(t)
	cases := []struct {
		os            OSInfo
		cycle, status string
	}{
		{OSInfo{Name: "Debian GNU/Linux", Platform: "debian", Version: "12", Major: "12"}, "12", "supported"},
		{OSInfo{Name: "Debian GNU/Linux", Platform: "debian", Version: "11.11"}, "11", "eol"},
		{OSInfo{Name: "Ubuntu", Platform: "ubuntu", Version: "24.04.3 LTS (Noble Numbat)", Major: "24", Minor: "4"}, "24.04", "supported"},
		{OSInfo{Name: "Microsoft Windows 11 Pro", Platform: "windows", Version: "10.0.26200.9911"}, "11-25h2-w", "supported"},
		{OSInfo{Name: "Microsoft Windows 11 Enterprise", Platform: "windows", Version: "10.0.26200.100"}, "11-25h2-e", "supported"},
		{OSInfo{Name: "Microsoft Windows 11 Enterprise LTSC", Platform: "windows", Version: "10.0.26100.1"}, "11-24h2-e-lts", "supported"},
		{OSInfo{Name: "Microsoft Windows 11 Home", Platform: "windows", Version: "10.0.26100.4"}, "11-24h2-w", "eol"},
		{OSInfo{Name: "Microsoft Windows 10 Pro", Platform: "windows", Version: "10.0.19045.6"}, "10-22h2", "eol"},
		{OSInfo{Name: "Microsoft Windows Server 2022 Datacenter", Platform: "windows", Version: "10.0.20348.1"}, "2022", "supported"},
	}
	for _, c := range cases {
		l, ok := s.OSLifecycle(c.os, testNow)
		if !ok || l.Cycle != c.cycle || l.Status != c.status {
			t.Errorf("%+v: %v %+v", c.os, ok, l)
		}
	}
	if _, ok := s.OSLifecycle(OSInfo{Name: "Arch Linux", Platform: "arch", Version: "rolling"}, testNow); ok {
		t.Error("unknown platform must not match")
	}
	l, _ := s.OSLifecycle(OSInfo{Platform: "debian", Major: "12"}, testNow)
	if l.EOL != "2028-06-30" || l.DaysLeft == nil || *l.DaysLeft != 585 || l.CycleLabel != "12 (Bookworm)" || l.ProductLabel != "Debian" {
		t.Errorf("debian 12: %+v", l)
	}
}

func TestPackageLifecycle(t *testing.T) {
	s := eolStore(t)
	cases := []struct {
		name, version, product, cycle, status string
	}{
		{"Microsoft .NET Runtime - 6.0.36 (x64)", "48.144.23186", "dotnet", "6", "eol"},
		{"Microsoft Windows Desktop Runtime - 8.0.27 (x86)", "64.108.52193", "dotnet", "8", "soon"},
		{"docker-ce", "5:29.1.3-1~debian.13~trixie", "docker-engine", "29.1", "soon"},
		{"pve-manager", "9.1.4", "proxmox-ve", "9", "supported"},
	}
	for _, c := range cases {
		product, cycles := PackageCandidates(c.name, c.version)
		l, ok := s.Lifecycle(product, cycles, testNow)
		if product != c.product || !ok || l.Cycle != c.cycle || l.Status != c.status {
			t.Errorf("%s: %s %v %v %+v", c.name, product, cycles, ok, l)
		}
	}
	// packages of the distribution itself are not tracked
	for _, p := range [][2]string{{"openssl", "3.0.17-1~deb12u2"}, {"postgresql-17", "17.6-0+deb13u1"}, {"nodejs", "20.19.2+dfsg-1"}, {"Steam", "2.10.91.91"}} {
		if product, _ := PackageCandidates(p[0], p[1]); product != "" {
			t.Errorf("%s %s matched %s", p[0], p[1], product)
		}
	}
	if product, cycles := PackageCandidates("postgresql-17", "17.6-1.pgdg13+1"); product != "postgresql" || !slices.Equal(cycles, []string{"17"}) {
		t.Errorf("pgdg: %s %v", product, cycles)
	}
	if product, cycles := PackageCandidates("Microsoft SQL Server 2019 (64-bit)", "15.0.2000.5"); product != "mssqlserver" || !slices.Equal(cycles, []string{"15.0", "15"}) {
		t.Errorf("sql server: %s %v", product, cycles)
	}
	if l, ok := s.Lifecycle("proxmox-ve", []string{"9"}, testNow); !ok || l.DaysLeft != nil || l.EOL != "" || l.Status != "supported" {
		t.Errorf("no announced end: %+v", l)
	}
	prefixes, names := PackageQuery()
	if !slices.Contains(prefixes, "Microsoft .NET Runtime") || !slices.Contains(names, "docker-ce") {
		t.Errorf("query: %v %v", prefixes, names)
	}
}
