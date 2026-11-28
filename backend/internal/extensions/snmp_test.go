// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

import (
	"context"
	"net"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/gosnmp/gosnmp"

	"ironwatch/internal/logproc"
	"ironwatch/internal/netguard"
	"ironwatch/internal/store"
)

// fakeAgent answers SNMPv1/v2c GET, GETNEXT and GETBULK from a fixed MIB on 127.0.0.1.
type fakeAgent struct {
	conn      *net.UDPConn
	community string
	oids      []string // sorted
	vals      map[string]gosnmp.SnmpPDU
}

func oidLess(a, b string) bool {
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(x) && i < len(y); i++ {
		if x[i] != y[i] {
			if len(x[i]) != len(y[i]) {
				return len(x[i]) < len(y[i])
			}
			return x[i] < y[i]
		}
	}
	return len(x) < len(y)
}

func startAgent(t *testing.T, community string, pdus ...gosnmp.SnmpPDU) *fakeAgent {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	a := &fakeAgent{conn: c, community: community, vals: map[string]gosnmp.SnmpPDU{}}
	for _, p := range pdus {
		p.Name = normOID(p.Name)
		a.vals[p.Name] = p
		a.oids = append(a.oids, p.Name)
	}
	sort.Slice(a.oids, func(i, j int) bool { return oidLess(a.oids[i], a.oids[j]) })
	t.Cleanup(func() { _ = c.Close() })
	go a.serve()
	return a
}

func (a *fakeAgent) addr() string { return a.conn.LocalAddr().String() }

func (a *fakeAgent) next(oid string) (gosnmp.SnmpPDU, bool) {
	oid = normOID(oid)
	for _, o := range a.oids {
		if oidLess(oid, o) {
			p := a.vals[o]
			p.Name = "." + o
			return p, true
		}
	}
	return gosnmp.SnmpPDU{Name: "." + oid, Type: gosnmp.EndOfMibView}, false
}

func (a *fakeAgent) serve() {
	buf := make([]byte, 65535)
	for {
		n, from, err := a.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		req, err := gosnmp.Default.SnmpDecodePacket(buf[:n])
		if err != nil || req.Community != a.community {
			continue // wrong community: no answer, like real agents
		}
		resp := &gosnmp.SnmpPacket{Version: req.Version, Community: req.Community, PDUType: gosnmp.GetResponse, RequestID: req.RequestID}
		switch req.PDUType {
		case gosnmp.GetRequest:
			for _, v := range req.Variables {
				p, ok := a.vals[normOID(v.Name)]
				if !ok {
					if req.Version == gosnmp.Version1 {
						resp.Error, resp.ErrorIndex = gosnmp.NoSuchName, 1
						resp.Variables = req.Variables
						break
					}
					p = gosnmp.SnmpPDU{Type: gosnmp.NoSuchObject}
				}
				p.Name = v.Name
				resp.Variables = append(resp.Variables, p)
			}
		case gosnmp.GetNextRequest:
			for _, v := range req.Variables {
				p, ok := a.next(v.Name)
				if !ok && req.Version == gosnmp.Version1 {
					resp.Error, resp.ErrorIndex = gosnmp.NoSuchName, 1
				}
				resp.Variables = append(resp.Variables, p)
			}
		case gosnmp.GetBulkRequest:
			for _, v := range req.Variables {
				cur := v.Name
				for i := 0; i < int(req.MaxRepetitions); i++ {
					p, ok := a.next(cur)
					resp.Variables = append(resp.Variables, p)
					if !ok {
						break
					}
					cur = p.Name
				}
			}
		default:
			continue
		}
		out, err := resp.MarshalMsg()
		if err == nil {
			_, _ = a.conn.WriteToUDP(out, from)
		}
	}
}

func testMIB() []gosnmp.SnmpPDU {
	return []gosnmp.SnmpPDU{
		{Name: "1.3.6.1.2.1.1.1.0", Type: gosnmp.OctetString, Value: []byte("Smart-UPS 1500")},
		{Name: "1.3.6.1.2.1.1.3.0", Type: gosnmp.TimeTicks, Value: uint32(123456)},
		{Name: "1.3.6.1.2.1.2.2.1.2.1", Type: gosnmp.OctetString, Value: []byte("lo")},
		{Name: "1.3.6.1.2.1.2.2.1.2.2", Type: gosnmp.OctetString, Value: []byte("eth0")},
		{Name: "1.3.6.1.2.1.2.2.1.2.10", Type: gosnmp.OctetString, Value: []byte("eth1")},
		{Name: "1.3.6.1.2.1.2.2.1.6.2", Type: gosnmp.OctetString, Value: []byte{0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e}},
		{Name: "1.3.6.1.2.1.2.2.1.10.1", Type: gosnmp.Counter32, Value: uint(100)},
		{Name: "1.3.6.1.2.1.2.2.1.10.2", Type: gosnmp.Counter32, Value: uint(2000)},
		{Name: "1.3.6.1.2.1.2.2.1.10.10", Type: gosnmp.Counter32, Value: uint(30000)},
		{Name: "1.3.6.1.2.1.33.1.4.1.0", Type: gosnmp.Integer, Value: 3},
		{Name: "1.3.6.1.2.1.33.1.2.4.0", Type: gosnmp.Integer, Value: 97},
	}
}

const snmpPackage = `
ironwatch: 1
id: test-snmp
version: 1.0.0
name: Test SNMP
device:
  class: network
  collect:
    timeout: 5s
    requests:
      - id: system
        snmp: {}
        metrics:
          - name: dev_info
            oid: 1.3.6.1.2.1.1.1.0
            const: 1
            labels: { model: 1.3.6.1.2.1.1.1.0 }
          - name: dev_uptime_seconds
            oid: .1.3.6.1.2.1.1.3.0
            scale: 0.01
          - name: ups_on_battery
            oid: 1.3.6.1.2.1.33.1.4.1.0
            map: { "5": 1, "*": 0 }
          - name: ups_battery_charge
            oid: 1.3.6.1.2.1.33.1.2.4.0
      - id: interfaces
        format: snmp
        optional: true
        metrics:
          - name: if_in_octets
            walk: 1.3.6.1.2.1.2.2.1.10
            labels: { ifindex: index, ifname: 1.3.6.1.2.1.2.2.1.2, mac: 1.3.6.1.2.1.2.2.1.6 }
          - name: if_missing
            oid: 1.3.6.1.4.1.99999.1.0
`

func sampleBy(res Result, name string, label ...string) (Sample, bool) {
	for _, s := range res.Samples {
		if s.Name != name {
			continue
		}
		ok := true
		for i := 0; i+1 < len(label); i += 2 {
			ok = ok && s.Labels[label[i]] == label[i+1]
		}
		if ok {
			return s, true
		}
	}
	return Sample{}, false
}

func TestSNMPPackage(t *testing.T) {
	m, err := Parse([]byte(snmpPackage))
	if err != nil {
		t.Fatal(err)
	}
	d := m.Device
	// the standard settings used by the SNMP block were added in front
	var keys []string
	for _, s := range d.Settings {
		keys = append(keys, s.Key)
	}
	if strings.Join(keys, ",") != "address,snmp_version,snmp_community,snmp_user,snmp_auth_protocol,snmp_auth_password,snmp_priv_protocol,snmp_priv_password,snmp_context" {
		t.Fatalf("settings %v", keys)
	}
	if d.Collect.Requests[0].Format != "snmp" || d.Collect.Requests[0].SNMP.Target != "{{address}}" {
		t.Fatalf("defaults %+v", d.Collect.Requests[0])
	}

	agent := startAgent(t, "s3cret", testMIB()...)
	for _, ver := range []string{"2c", "1"} {
		res := Poll(context.Background(), d, Values{"address": agent.addr(), "snmp_version": ver, "snmp_community": "s3cret"})
		if !res.Up {
			t.Fatalf("v%s: %+v", ver, res.Requests)
		}
		if s, ok := sampleBy(res, "dev_info", "model", "Smart-UPS 1500"); !ok || s.Value != 1 {
			t.Fatalf("v%s info: %+v", ver, res.Samples)
		}
		if s, _ := sampleBy(res, "dev_uptime_seconds"); s.Value != 1234.56 {
			t.Fatalf("v%s uptime %v", ver, s.Value)
		}
		if s, ok := sampleBy(res, "ups_on_battery"); !ok || s.Value != 0 {
			t.Fatalf("v%s on battery %+v", ver, s)
		}
		if s, ok := sampleBy(res, "ups_battery_charge"); !ok || s.Value != 97 {
			t.Fatalf("v%s charge %+v", ver, s)
		}
		if s, ok := sampleBy(res, "if_in_octets", "ifindex", "10", "ifname", "eth1"); !ok || s.Value != 30000 {
			t.Fatalf("v%s walk: %+v", ver, res.Samples)
		}
		if s, ok := sampleBy(res, "if_in_octets", "ifindex", "2", "mac", "00:1a:2b:3c:4d:5e"); !ok || s.Value != 2000 {
			t.Fatalf("v%s mac label: %+v", ver, res.Samples)
		}
		if n := res.Requests[1].Samples; n != 3 {
			t.Fatalf("v%s rows %d", ver, n)
		}
		if w := res.Requests[1].Warning; !strings.Contains(w, "if_missing") {
			t.Fatalf("v%s missing OID should be a warning: %+v", ver, res.Requests[1])
		}
	}

	// wrong community: no answer, the device is down with a helpful message
	res := Poll(context.Background(), d, Values{"address": agent.addr(), "snmp_version": "2c", "snmp_community": "public"})
	if res.Up || !strings.Contains(res.Requests[0].Error, "no answer") {
		t.Fatalf("wrong community: %+v", res.Requests)
	}
	// SNMPv3 without user is refused before sending anything
	res = Poll(context.Background(), d, Values{"address": agent.addr(), "snmp_version": "3"})
	if res.Up || !strings.Contains(res.Requests[0].Error, "user") {
		t.Fatalf("v3 without user: %+v", res.Requests)
	}
	// the core's network guard applies to SNMP as well
	g := netguard.New()
	res = PollWith(context.Background(), d, Values{"address": agent.addr(), "snmp_community": "s3cret"}, g.DialContext)
	if res.Up || !strings.Contains(res.Requests[0].Error, "not allowed") {
		t.Fatalf("guard: %+v", res.Requests)
	}
	_, port, _ := net.SplitHostPort(agent.addr())
	if err := g.SetAllowed([]string{"127.0.0.1:" + port}); err != nil {
		t.Fatal(err)
	}
	if res = PollWith(context.Background(), d, Values{"address": agent.addr(), "snmp_community": "s3cret"}, g.DialContext); !res.Up {
		t.Fatalf("allowed: %+v", res.Requests)
	}
}

func TestSNMPValidation(t *testing.T) {
	base := "ironwatch: 1\nid: bad-snmp\nversion: 1.0.0\nname: x\ndevice:\n  class: network\n  collect:\n    requests:\n      - id: r\n"
	for name, req := range map[string]string{
		"no oid":         "        snmp: {}\n        metrics: [{name: a}]",
		"oid and walk":   "        snmp: {}\n        metrics: [{name: a, oid: 1.3.6.1.0, walk: 1.3.6.1}]",
		"named oid":      "        snmp: {}\n        metrics: [{name: a, oid: sysUpTime.0}]",
		"index scalar":   "        snmp: {}\n        metrics: [{name: a, oid: 1.3.6.1.0, labels: {i: index}}]",
		"url":            "        snmp: {}\n        url: http://x\n        metrics: [{name: a, oid: 1.3.6.1.0}]",
		"oid with json":  "        url: http://x\n        format: json\n        metrics: [{name: a, value: v, oid: 1.3.6.1.0}]",
		"snmp with json": "        url: http://x\n        format: json\n        snmp: {}\n        metrics: [{name: a, value: v}]",
	} {
		if _, err := Parse([]byte(base + req)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// a package can define a standard setting itself and fix others in the snmp block
	m, err := Parse([]byte(base + "        snmp: {version: \"2c\", community: \"{{community}}\"}\n        metrics: [{name: a, oid: 1.3.6.1.0}]\n" +
		"  settings:\n  - {key: community, type: password, label: Community}\n  - {key: address, type: text, label: Host, required: true}"))
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, s := range m.Device.Settings {
		keys = append(keys, s.Key)
	}
	// fixed version 2c: neither a version setting nor the v3 fields are added
	if strings.Join(keys, ",") != "community,address" {
		t.Fatalf("settings %v", keys)
	}
	if _, err := Parse([]byte(base + "        snmp: {}\n        metrics: [{name: a, oid: 1.3.6.1.0}]\n  settings:\n  - {key: x, type: text, label: X, showIf: {nope: \"1\"}}")); err == nil {
		t.Fatal("showIf with unknown setting accepted")
	}
}

func TestSettingVisible(t *testing.T) {
	s := Setting{ShowIf: map[string]string{"snmp_version": "1|2c"}}
	if !s.Visible(map[string]string{"snmp_version": "2c"}) || s.Visible(map[string]string{"snmp_version": "3"}) || !(Setting{}).Visible(nil) {
		t.Fatal("visible")
	}
}

// The bundled UPS packages against a simulated device of each kind.
func TestBundledUPSPackages(t *testing.T) {
	load := func(file string) *Device {
		raw, err := os.ReadFile("../../../extensions/" + file)
		if err != nil {
			t.Fatal(err)
		}
		m, err := Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return m.Device
	}
	str := func(oid, s string) gosnmp.SnmpPDU {
		return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.OctetString, Value: []byte(s)}
	}
	num := func(oid string, v int) gosnmp.SnmpPDU {
		return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Integer, Value: v}
	}

	ups := startAgent(t, "public",
		str("1.3.6.1.2.1.33.1.1.1.0", "EATON"), str("1.3.6.1.2.1.33.1.1.2.0", "9PX 3000"), str("1.3.6.1.2.1.33.1.1.3.0", "3.1"),
		num("1.3.6.1.2.1.33.1.2.1.0", 2), num("1.3.6.1.2.1.33.1.2.2.0", 0), num("1.3.6.1.2.1.33.1.2.3.0", 42),
		num("1.3.6.1.2.1.33.1.2.4.0", 100), num("1.3.6.1.2.1.33.1.4.1.0", 5), num("1.3.6.1.2.1.33.1.6.1.0", 1),
		num("1.3.6.1.2.1.33.1.3.3.1.3.1", 231), num("1.3.6.1.2.1.33.1.4.4.1.5.1", 37), num("1.3.6.1.2.1.33.1.4.4.1.5.2", 41),
	)
	res := Poll(context.Background(), load("ups-mib.yaml"), Values{"address": ups.addr(), "snmp_version": "2c"})
	if !res.Up {
		t.Fatalf("ups-mib: %+v", res.Requests)
	}
	for name, want := range map[string]float64{"ups_on_battery": 1, "ups_battery_runtime_seconds": 2520, "ups_alarms": 1, "ups_battery_charge_percent": 100} {
		if s, ok := sampleBy(res, name); !ok || s.Value != want {
			t.Errorf("ups-mib %s = %v, want %v", name, s.Value, want)
		}
	}
	if s, ok := sampleBy(res, "ups_output_load_percent", "line", "2"); !ok || s.Value != 41 {
		t.Errorf("ups-mib load phase 2: %+v", res.Samples)
	}
	if _, ok := sampleBy(res, "ups_info", "manufacturer", "EATON", "model", "9PX 3000"); !ok {
		t.Errorf("ups-mib info: %+v", res.Samples)
	}

	apc := startAgent(t, "public",
		str("1.3.6.1.4.1.318.1.1.1.1.1.1.0", "Smart-UPS 1500"), str("1.3.6.1.4.1.318.1.1.1.1.2.1.0", "UPS 09.3"), str("1.3.6.1.4.1.318.1.1.1.1.2.3.0", "AS1234567890"),
		num("1.3.6.1.4.1.318.1.1.1.2.1.1.0", 2), gosnmp.SnmpPDU{Name: "1.3.6.1.4.1.318.1.1.1.2.2.1.0", Type: gosnmp.Gauge32, Value: uint(88)},
		gosnmp.SnmpPDU{Name: "1.3.6.1.4.1.318.1.1.1.2.2.3.0", Type: gosnmp.TimeTicks, Value: uint32(186000)},
		num("1.3.6.1.4.1.318.1.1.1.2.2.4.0", 2), num("1.3.6.1.4.1.318.1.1.1.4.1.1.0", 2),
		gosnmp.SnmpPDU{Name: "1.3.6.1.4.1.318.1.1.1.4.2.3.0", Type: gosnmp.Gauge32, Value: uint(23)},
	)
	res = Poll(context.Background(), load("apc-ups.yaml"), Values{"address": apc.addr(), "snmp_version": "1"})
	if !res.Up || res.Requests[1].Error == "" {
		t.Fatalf("apc: %+v", res.Requests) // the optional details are all missing here
	}
	for name, want := range map[string]float64{"apc_ups_on_battery": 0, "apc_ups_battery_runtime_seconds": 1860, "apc_ups_battery_replace": 1, "apc_ups_output_load_percent": 23} {
		if s, ok := sampleBy(res, name); !ok || s.Value != want {
			t.Errorf("apc %s = %v, want %v", name, s.Value, want)
		}
	}
}

func TestPackageSyslogRules(t *testing.T) {
	raw, err := os.ReadFile("../../../extensions/apc-ups.yaml")
	if err != nil {
		t.Fatal(err)
	}
	apc, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	fritz := &Manifest{ID: "fritz", Device: &Device{Class: "network"}}
	active := func(id string) (*Manifest, bool) {
		switch id {
		case "apc-ups":
			return apc, true
		case "fritz":
			return fritz, true
		}
		return nil, false
	}
	rules, senders, err := syslogFor(active, []store.ExtensionInstance{
		{ExtensionID: "apc-ups", TenantSlug: "acme", Name: "ups-1", Enabled: true, Collector: "coll-a", Settings: map[string]string{"address": "10.0.0.50:161"}},
		{ExtensionID: "apc-ups", TenantSlug: "beta", Name: "ups-2", Enabled: true, Settings: map[string]string{"address": "ups2.example.org"}},
		{ExtensionID: "apc-ups", TenantSlug: "acme", Name: "ups-off", Enabled: false},
		{ExtensionID: "fritz", TenantSlug: "acme", Name: "fritz", Enabled: true, Settings: map[string]string{"address": "192.168.178.1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != len(apc.Device.Syslog) {
		t.Fatalf("%d rules", len(rules))
	}
	sc := rules[0].Spec.Scope
	if strings.Join(sc.Hosts, ",") != "ups-1,ups-2" || strings.Join(sc.Tenants, ",") != "acme,beta" || sc.Sources[0] != "syslog" {
		t.Fatalf("scope %+v", sc)
	}
	if len(senders) != 2 || senders[0] != (SyslogSender{Name: "ups-1", Tenant: "acme", Address: "10.0.0.50", Collector: "coll-a"}) || senders[1].Name != "fritz" {
		t.Fatalf("senders %+v", senders)
	}
	// the APC rules on a real line
	res := logproc.Apply(rules, "", logproc.Labels{Tenant: "acme", Host: "ups-1", Source: "syslog"}, "UPS: Self-Test passed.")
	if res.Fields["event"] != "self_test" || res.Fields["result"] != "passed" {
		t.Fatalf("fields %v", res.Fields)
	}
}
