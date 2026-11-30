// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package discovery

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseSubnet(t *testing.T) {
	for _, ok := range []string{"192.168.10.0/24", "10.1.2.0/22", "172.16.5.7/30", "192.168.1.5"} {
		if _, err := ParseSubnet(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"10.0.0.0/21", "8.8.8.0/24", "198.51.100.0/24", "fd00::/120", "192.168.1.0/33", "nonsense", "172.32.0.0/24", "100.64.0.0/24"} {
		if _, err := ParseSubnet(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	if p, _ := ParseSubnet("192.168.10.77/24"); p.String() != "192.168.10.0/24" {
		t.Fatalf("not masked: %s", p)
	}
}

func TestConfigNormalize(t *testing.T) {
	c := Config{Subnets: []string{"192.168.1.0/24", " ", "192.168.1.9/24"}, Exclude: []string{"192.168.1.1", "192.168.1.128/25"}}
	if f, err := c.Normalize(); err != nil {
		t.Fatal(f, err)
	}
	if !slices.Equal(c.Subnets, []string{"192.168.1.0/24"}) || !slices.Equal(c.Exclude, []string{"192.168.1.1", "192.168.1.128/25"}) ||
		!slices.Equal(c.Ports, sortedDefaultPorts()) || c.Rate != DefaultRate {
		t.Fatalf("%+v", c)
	}
	for _, bad := range []Config{
		{Subnets: []string{"8.8.8.0/24"}},
		{Exclude: []string{"x"}},
		{Ports: []int{0}},
		{Ports: make([]int, MaxPorts+1)},
		{Rate: MaxRate + 1},
		{Subnets: make([]string, MaxSubnets+1)},
		// 16 × /22 with 32 ports at 10 probes/s would take far more than the run may
		{Subnets: []string{"10.0.0.0/22", "10.0.4.0/22", "10.0.8.0/22", "10.0.12.0/22"}, Ports: make32(), Rate: 10},
	} {
		if _, err := bad.Normalize(); err == nil {
			t.Errorf("accepted: %+v", bad)
		}
	}
}

func make32() []int {
	p := make([]int, 32)
	for i := range p {
		p[i] = i + 1
	}
	return p
}

func TestEstimate(t *testing.T) {
	// 1022 addresses × (13 ports + echo) at 100/s
	if d := Estimate(1022, 13, 100); d < 143*time.Second || d > 144*time.Second {
		t.Fatal(d)
	}
	// the largest default configuration fits
	if d := Estimate(MaxDevices, len(DefaultPorts), DefaultRate); d > MaxPlannedDuration {
		t.Fatal(d)
	}
}

func sortedDefaultPorts() []int {
	p := slices.Clone(DefaultPorts)
	slices.Sort(p)
	return p
}

func TestScopeTargets(t *testing.T) {
	s := NewScope([]string{"192.168.1.0/29", "192.168.1.0/30", "10.0.0.4/31"}, []string{"192.168.1.3", "192.168.1.5/32"})
	var got []string
	for _, a := range s.Targets() {
		got = append(got, a.String())
	}
	// /29 without network (.0) and broadcast (.7), .3 and .5 excluded; the /30 adds nothing new; /31 has no
	// network or broadcast address
	want := []string{"192.168.1.1", "192.168.1.2", "192.168.1.4", "192.168.1.6", "10.0.0.4", "10.0.0.5"}
	if !slices.Equal(got, want) {
		t.Fatalf("%v", got)
	}
	if s.Contains(netip.MustParseAddr("192.168.1.3")) || !s.Contains(netip.MustParseAddr("192.168.1.6")) || s.Contains(netip.MustParseAddr("192.168.2.1")) {
		t.Fatal("contains")
	}
	if n := len(NewScope([]string{"10.20.0.0/22"}, nil).Targets()); n != 1022 {
		t.Fatalf("/22: %d", n)
	}
}

func TestMACAndVendor(t *testing.T) {
	if NormalizeMAC("00-1B-63-AA-BB-CC") != "00:1b:63:aa:bb:cc" || NormalizeMAC("001b.63aa.bbcc") != "00:1b:63:aa:bb:cc" ||
		NormalizeMAC("00:00:00:00:00:00") != "" || NormalizeMAC("zz:1b:63:aa:bb:cc") != "" || NormalizeMAC("") != "" {
		t.Fatal("normalize")
	}
	if !RandomizedMAC("da:a1:19:00:00:01") || RandomizedMAC("00:11:32:00:00:01") || RandomizedMAC("") {
		t.Fatal("randomized")
	}
}

func TestParseARP(t *testing.T) {
	in := `IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         00:11:32:aa:bb:cc     *        eth0
192.168.1.9      0x1         0x0         00:00:00:00:00:00     *        eth0
192.168.1.20     0x1         0x6         00:00:0C:01:02:03     *        eth0
garbage
`
	m, err := parseARP(strings.NewReader(in))
	if err != nil || len(m) != 2 || m[netip.MustParseAddr("192.168.1.20")] != "00:00:0c:01:02:03" {
		t.Fatalf("%v %v", m, err)
	}
	f := t.TempDir() + "/arp"
	_ = os.WriteFile(f, []byte(in), 0o600)
	if m, err := (&SystemNetwork{ARPFile: f}).Neighbors(); err != nil || len(m) != 2 {
		t.Fatalf("%v %v", m, err)
	}
}

func TestEchoRequest(t *testing.T) {
	b := echoRequest(0x1234, 7)
	if b[0] != 8 || b[1] != 0 || b[4] != 0x12 || b[5] != 0x34 || b[7] != 7 || checksum(b) != 0 {
		t.Fatalf("% x", b)
	}
}

func TestCheckCredential(t *testing.T) {
	for _, ok := range []SNMPCredential{
		{Version: "2c", Community: "public"},
		{Version: "3", User: "mon", AuthPassword: "authpass1", PrivPassword: "privpass1"},
		{Version: "3", User: "mon", AuthProtocol: "SHA256", AuthPassword: "authpass1"},
	} {
		if err := CheckCredential(ok); err != nil {
			t.Errorf("%+v: %v", ok, err)
		}
	}
	for _, bad := range []SNMPCredential{
		{Version: "2c"},
		{Version: "3"},
		{Version: "4", Community: "x"},
		{Version: "3", User: "u", AuthPassword: "a", AuthProtocol: "XYZ"},
		{Version: "3", User: "u", PrivPassword: "p"},
	} {
		if err := CheckCredential(bad); err == nil {
			t.Errorf("accepted: %+v", bad)
		}
	}
}

func TestClassify(t *testing.T) {
	cases := []struct {
		id   Identity
		typ  string
		pkgs []string
	}{
		{Identity{SNMP: &SNMPIdentity{ObjectID: "1.3.6.1.4.1.318.1.3.27", Descr: "APC Web/SNMP Management Card (MB:v4.1.0 PF:v6.8.2 PN:apc_hw05_aos_682.bin AF1:v6.8.2 AN1:apc_hw05_sumx_682.bin MN:SMT1500RMI2U)"}}, TypeUPS, []string{"apc-ups"}},
		{Identity{SNMP: &SNMPIdentity{ObjectID: ".1.3.6.1.4.1.318.1.3.4.6", Descr: "APC Web/SNMP Management Card (MN:AP8853 Rack PDU)"}}, TypePDU, []string{"apc-rpdu"}},
		{Identity{SNMP: &SNMPIdentity{ObjectID: "1.3.6.1.4.1.6574.1", Descr: "Linux nas01 5.10.55+ #72806 SMP"}}, TypeNAS, []string{"synology-dsm"}},
		{Identity{SNMP: &SNMPIdentity{ObjectID: "1.3.6.1.4.1.12325.1.1.2.1.1", Descr: "pfSense fw01.example.org 2.7.2-RELEASE"}}, TypeFirewall, []string{"pfsense"}},
		{Identity{SNMP: &SNMPIdentity{ObjectID: "1.3.6.1.4.1.8072.3.2.10", Descr: "Linux web01 6.1.0-18-amd64"}, Ports: []int{22, 8006}}, TypeLinux, []string{"proxmox-ve"}},
		{Identity{Ports: []int{22, 8007}}, TypeBackup, []string{"proxmox-backup-server"}},
		{Identity{Vendor: "AVM Audiovisuelles Marketing und Computersysteme GmbH", Ports: []int{80, 443}}, TypeRouter, []string{"avm-fritzbox"}},
		{Identity{Vendor: "Ubiquiti Inc", Ports: []int{22}}, TypeNetwork, []string{"unifi-network"}},
		{Identity{Vendor: "Brother Industries, LTD.", Ports: []int{80, 9100}}, TypePrinter, nil},
		{Identity{Ports: []int{445, 3389}}, TypeWindows, nil},
		{Identity{Ports: []int{80}}, TypeUnknown, nil},
	}
	for _, c := range cases {
		g := Classify(c.id)
		var ids []string
		for _, p := range g.Packages {
			ids = append(ids, p.ID)
		}
		if g.Type != c.typ || !slices.Equal(ids, c.pkgs) {
			t.Errorf("%+v: got %q %v, want %q %v", c.id, g.Type, ids, c.typ, c.pkgs)
		}
	}
	if g := Classify(Identity{Ports: []int{22, 8006}}); len(g.Packages) != 1 || g.Packages[0].Port != 8006 {
		t.Fatalf("port of the package: %+v", g)
	}
}

// Every package the classification suggests is in the catalog.
func TestClassifyPackagesInCatalog(t *testing.T) {
	raw, err := os.ReadFile("../../../extensions/index.json")
	if err != nil {
		t.Fatal(err)
	}
	var idx struct {
		Extensions []struct {
			ID string `json:"id"`
		} `json:"extensions"`
	}
	if err := json.Unmarshal(raw, &idx); err != nil {
		t.Fatal(err)
	}
	for _, p := range CatalogPackages() {
		if !slices.ContainsFunc(idx.Extensions, func(e struct {
			ID string `json:"id"`
		}) bool {
			return e.ID == p
		}) {
			t.Errorf("package %q is not in the catalog", p)
		}
	}
}

// fakeNet is a network of a few hosts.
type fakeNet struct {
	mu        sync.Mutex
	pingErr   error
	pings     map[netip.Addr]bool
	open      map[netip.AddrPort]bool
	refused   map[netip.Addr]bool
	arp       map[netip.Addr]string
	names     map[netip.Addr]string
	snmp      map[netip.Addr]SNMPCredential // the credential the host accepts
	connects  []netip.AddrPort
	snmpTries int
}

func (f *fakeNet) Ping(ctx context.Context, targets []netip.Addr, wait func(context.Context) error) (map[netip.Addr]bool, error) {
	if f.pingErr != nil {
		return nil, f.pingErr
	}
	out := map[netip.Addr]bool{}
	for _, a := range targets {
		if wait(ctx) != nil {
			break
		}
		if f.pings[a] {
			out[a] = true
		}
	}
	// replies from outside the scope are ignored by the scanner
	out[netip.MustParseAddr("192.0.2.99")] = true
	return out, nil
}

func (f *fakeNet) Connect(_ context.Context, ip netip.Addr, port int, _ time.Duration) ConnState {
	ap := netip.AddrPortFrom(ip, uint16(port))
	f.mu.Lock()
	f.connects = append(f.connects, ap)
	f.mu.Unlock()
	switch {
	case f.open[ap]:
		return ConnOpen
	case f.refused[ip]:
		return ConnRefused
	}
	return ConnSilent
}

func (f *fakeNet) Neighbors() (map[netip.Addr]string, error) { return f.arp, nil }

func (f *fakeNet) LookupAddr(_ context.Context, ip netip.Addr) string { return f.names[ip] }

func (f *fakeNet) SNMP(_ context.Context, ip netip.Addr, c SNMPCredential, _ time.Duration) (*SNMPIdentity, error) {
	f.mu.Lock()
	f.snmpTries++
	f.mu.Unlock()
	if want, ok := f.snmp[ip]; ok && want == c {
		return &SNMPIdentity{Name: "sw01", Descr: "test switch", ObjectID: "1.3.6.1.4.1.9.1.1"}, nil
	}
	return nil, errors.New("timeout")
}

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestScannerRun(t *testing.T) {
	v3 := SNMPCredential{Version: "3", User: "mon", AuthPassword: "authpass1"}
	n := &fakeNet{
		pings:   map[netip.Addr]bool{addr("192.168.5.2"): true},
		open:    map[netip.AddrPort]bool{netip.MustParseAddrPort("192.168.5.3:443"): true, netip.MustParseAddrPort("192.168.5.3:22"): true},
		refused: map[netip.Addr]bool{addr("192.168.5.4"): true},
		// .5 drops everything but answered ARP; .200 is outside the range; .6 is excluded
		arp: map[netip.Addr]string{addr("192.168.5.5"): "00:11:32:01:02:03", addr("192.168.4.200"): "00:11:32:01:02:04",
			addr("192.168.5.6"): "00:11:32:01:02:05", addr("192.168.5.2"): "00-00-0C-00-00-01"},
		names: map[netip.Addr]string{addr("192.168.5.3"): "web01.example.org"},
		snmp:  map[netip.Addr]SNMPCredential{addr("192.168.5.2"): v3},
	}
	sc := &Scanner{Net: n, Parallel: 4}
	job := Job{Site: 7, Subnets: []string{"192.168.5.0/29"}, Exclude: []string{"192.168.5.6"}, Ports: []int{22, 443}, Rate: MaxRate,
		SNMP: []SNMPCredential{{Version: "2c", Community: "public"}, v3}}
	rep := sc.Run(context.Background(), job)
	if rep.Site != 7 || rep.Error != "" || rep.Scanned != 5 {
		t.Fatalf("%+v", rep)
	}
	var ips []string
	for _, d := range rep.Devices {
		ips = append(ips, d.IP)
	}
	if !slices.Equal(ips, []string{"192.168.5.2", "192.168.5.3", "192.168.5.4", "192.168.5.5"}) {
		t.Fatalf("devices: %v", ips)
	}
	d2, d3, d5 := rep.Devices[0], rep.Devices[1], rep.Devices[3]
	if d2.MAC != "00:00:0c:00:00:01" || d2.SNMP == nil || d2.SNMP.Name != "sw01" {
		t.Fatalf("ping + snmp v3 (second credential): %+v", d2)
	}
	if !slices.Equal(d3.Ports, []int{22, 443}) || d3.Hostname != "web01.example.org" || d3.SNMP != nil {
		t.Fatalf("ports + name: %+v", d3)
	}
	if d5.MAC != "00:11:32:01:02:03" || len(d5.Ports) != 0 {
		t.Fatalf("arp only: %+v", d5)
	}
	// every target and port probed once; excluded addresses never
	if len(n.connects) != 5*2 {
		t.Fatalf("connects: %d", len(n.connects))
	}
	for _, c := range n.connects {
		if c.Addr() == addr("192.168.5.6") {
			t.Fatal("excluded address probed")
		}
	}
	// both credentials on the SNMP host, both (failing) on the three others
	if n.snmpTries != 2+3*2 {
		t.Fatalf("snmp tries: %d", n.snmpTries)
	}
}

func TestScannerWithoutICMPAndRate(t *testing.T) {
	n := &fakeNet{pingErr: errors.New("operation not permitted"), refused: map[netip.Addr]bool{addr("10.0.0.1"): true}}
	sc := &Scanner{Net: n}
	start := time.Now()
	// 2 addresses × 2 ports = 4 probes at 20/s: about 150 ms
	rep := sc.Run(context.Background(), Job{Subnets: []string{"10.0.0.0/30"}, Ports: []int{1, 2}, Rate: 20})
	if el := time.Since(start); el < 120*time.Millisecond {
		t.Fatalf("rate limit not applied: %s", el)
	}
	if len(rep.Devices) != 1 || rep.Devices[0].IP != "10.0.0.1" {
		t.Fatalf("%+v", rep)
	}
}

// A firewall that rejects for a routed range answers every address with a reset: those do not count, hosts with
// an open port, an echo reply or an ARP entry still do.
func TestScannerRejectingFirewall(t *testing.T) {
	refused := map[netip.Addr]bool{}
	for _, a := range NewScope([]string{"10.1.0.0/24"}, nil).Targets() {
		refused[a] = true
	}
	refused[addr("10.2.0.9")] = true // another range: a single reset counts
	n := &fakeNet{
		pings:   map[netip.Addr]bool{addr("10.1.0.7"): true},
		open:    map[netip.AddrPort]bool{netip.MustParseAddrPort("10.1.0.5:22"): true},
		refused: refused,
	}
	rep := (&Scanner{Net: n}).Run(context.Background(), Job{Subnets: []string{"10.1.0.0/24", "10.2.0.0/24"}, Ports: []int{22}, Rate: MaxRate})
	var ips []string
	for _, d := range rep.Devices {
		ips = append(ips, d.IP)
	}
	if !slices.Equal(ips, []string{"10.1.0.5", "10.1.0.7", "10.2.0.9"}) {
		t.Fatalf("%v", ips)
	}
}

func TestScannerCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rep := (&Scanner{Net: &fakeNet{}}).Run(ctx, Job{Subnets: []string{"10.0.0.0/24"}, Ports: []int{22}, Rate: 1})
	if !strings.HasPrefix(rep.Error, "cancelled") || len(rep.Devices) != 0 {
		t.Fatalf("%+v", rep)
	}
}
