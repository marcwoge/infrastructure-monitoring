// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package topology

import (
	"encoding/hex"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/gosnmp/gosnmp"
)

// recorded is a walk recorded with "snmpwalk -On" (types STRING, Hex-STRING, INTEGER).
type recorded []gosnmp.SnmpPDU

func loadWalk(t *testing.T, name string) recorded {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var out recorded
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		if strings.HasPrefix(line, "#") || strings.TrimSpace(line) == "" {
			continue
		}
		if !strings.HasPrefix(line, ".") { // continuation of a multi-line STRING
			p := &out[len(out)-1]
			p.Value = append(p.Value.([]byte), []byte("\n"+strings.TrimSuffix(line, `"`))...)
			continue
		}
		oid, rest, _ := strings.Cut(line, " = ")
		typ, val, _ := strings.Cut(rest, ": ")
		p := gosnmp.SnmpPDU{Name: oid}
		switch typ {
		case "STRING":
			p.Type, p.Value = gosnmp.OctetString, []byte(strings.TrimSuffix(strings.TrimPrefix(val, `"`), `"`))
		case "Hex-STRING":
			b, err := hex.DecodeString(strings.ReplaceAll(val, " ", ""))
			if err != nil {
				t.Fatalf("%s: %v", line, err)
			}
			p.Type, p.Value = gosnmp.OctetString, b
		case "INTEGER":
			n, _ := strconv.Atoi(val)
			p.Type, p.Value = gosnmp.Integer, n
		default:
			t.Fatalf("type %q", typ)
		}
		out = append(out, p)
	}
	return out
}

func (r recorded) Walk(root string, fn gosnmp.WalkFunc) error {
	prefix := "." + root + "."
	for _, p := range r {
		if strings.HasPrefix(p.Name, prefix) {
			if err := fn(p); err != nil {
				return err
			}
		}
	}
	return nil
}

func TestCollectLLDP(t *testing.T) {
	got, err := Collect(loadWalk(t, "lldp-switch.walk"))
	if err != nil {
		t.Fatal(err)
	}
	want := []Neighbor{
		{Protocol: ProtoLLDP, LocalPort: "ge-0/0/3", ChassisID: "02:00:5e:00:53:01", PortID: "02:00:5e:00:53:01", PortDesc: "eno1",
			SysName: "web1.example.org", SysDescr: "Debian GNU/Linux 13 (trixie) Linux 6.12.0-amd64"},
		// the local port ID is a MAC address: its description names the port; the row of the second time mark is
		// the same neighbour
		{Protocol: ProtoLLDP, LocalPort: "xe-0/1/0", ChassisID: "02:00:5e:00:53:fe", PortID: "Gi1/0/48", PortDesc: "uplink to core",
			SysName: "sw-access-02", SysDescr: "Example Switch OS 15.2", MgmtAddr: "192.0.2.12"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %+v\nwant %+v", got, want)
	}
}

func TestCollectCDP(t *testing.T) {
	got, err := Collect(loadWalk(t, "cdp-router.walk"))
	if err != nil {
		t.Fatal(err)
	}
	want := []Neighbor{
		{Protocol: ProtoCDP, LocalPort: "Gi0/0/1", PortID: "GigabitEthernet0/0", SysName: "fw-edge.example.org", SysDescr: "example ISR", MgmtAddr: "198.51.100.7"},
		{Protocol: ProtoCDP, LocalPort: "Te0/1/0", PortID: "TenGigabitEthernet1/1/1", SysName: "sw-access-02", SysDescr: "example C9300", MgmtAddr: "192.0.2.12"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %+v\nwant %+v", got, want)
	}
}

func TestCollectWithoutNeighbourMIBs(t *testing.T) {
	got, err := Collect(loadWalk(t, "no-lldp.walk"))
	if err != nil || got == nil || len(got) != 0 {
		t.Fatalf("%v %v", got, err)
	}
}

func TestTypedIDs(t *testing.T) {
	pdu := func(b ...byte) gosnmp.SnmpPDU { return gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: b} }
	for _, c := range []struct {
		p       gosnmp.SnmpPDU
		subtype int
		want    string
	}{
		{pdu(0x02, 0, 0x5e, 0, 0x53, 0x10), 4, "02:00:5e:00:53:10"},
		{pdu(1, 192, 0, 2, 1), 5, "192.0.2.1"},
		{pdu([]byte("sw01")...), 7, "sw01"},
		{pdu(0xff, 0x01, 0x02), 7, "ff0102"},
		{pdu(0x02, 0, 0x5e, 0, 0x53, 0x11), 7, "02:00:5e:00:53:11"}, // binary, six bytes: a MAC address
	} {
		if got := typedID(c.p, c.subtype, 4, 5); got != c.want {
			t.Errorf("%v/%d: %q, want %q", c.p.Value, c.subtype, got, c.want)
		}
	}
	if a := indexAddress(strings.Split("1.4.192.0.2.300", ".")); a != "" {
		t.Errorf("invalid octet accepted: %q", a)
	}
}

func TestSplitAddress(t *testing.T) {
	for in, want := range map[string]string{"192.0.2.1": "192.0.2.1:161", "sw01.example.org:1161": "sw01.example.org:1161",
		"[2001:db8::1]:161": "2001:db8::1:161", "2001:db8::1": "2001:db8::1:161"} {
		h, p, err := SplitAddress(in)
		if err != nil || h+":"+strconv.Itoa(int(p)) != want {
			t.Errorf("%s: %s %d %v", in, h, p, err)
		}
	}
	for _, bad := range []string{"", "a b", "host:0", "host:99999"} {
		if _, _, err := SplitAddress(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if NormalizeMAC("02-00-5E-00-53-01") != "02:00:5e:00:53:01" || NormalizeMAC("zz") != "" {
		t.Error("NormalizeMAC")
	}
}
