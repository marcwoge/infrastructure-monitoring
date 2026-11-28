// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

import (
	"bufio"
	"context"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"

	"ironwatch/internal/netguard"
)

// fakeUPSD is a minimal upsd: it answers "LIST VAR <ups>" as described in the NUT network
// protocol (BEGIN/VAR/END, values in double quotes with \" and \\ escaped) and records the
// commands it received.
type fakeUPSD struct {
	ln   net.Listener
	mu   sync.Mutex
	cmds []string
	ups  string
	vars [][2]string
	err  string // answer "ERR <err>" instead of the list
}

func startUPSD(t *testing.T, ups string, vars [][2]string) *fakeUPSD {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeUPSD{ln: ln, ups: ups, vars: vars}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return f
}

func (f *fakeUPSD) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	sc := bufio.NewScanner(c)
	for sc.Scan() {
		line := sc.Text()
		f.mu.Lock()
		f.cmds = append(f.cmds, line)
		errAnswer, vars := f.err, f.vars
		f.mu.Unlock()
		switch {
		case line == "LOGOUT":
			_, _ = c.Write([]byte("OK Goodbye\n"))
			return
		case errAnswer != "":
			_, _ = c.Write([]byte("ERR " + errAnswer + "\n"))
		case strings.HasPrefix(line, "LIST VAR "):
			name := strings.TrimPrefix(line, "LIST VAR ")
			if name != f.ups {
				_, _ = c.Write([]byte("ERR UNKNOWN-UPS\n"))
				continue
			}
			var b strings.Builder
			b.WriteString("BEGIN LIST VAR " + name + "\n")
			for _, kv := range vars {
				val := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(kv[1])
				b.WriteString("VAR " + name + " " + kv[0] + ` "` + val + "\"\n")
			}
			b.WriteString("END LIST VAR " + name + "\n")
			_, _ = c.Write([]byte(b.String()))
		default:
			_, _ = c.Write([]byte("ERR UNKNOWN-COMMAND\n"))
		}
	}
}

func (f *fakeUPSD) set(vars [][2]string, errAnswer string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.vars, f.err = vars, errAnswer
}

func (f *fakeUPSD) commands() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.cmds...)
}

// readUpsc reads "name: value" lines as printed by upsc.
func readUpsc(t *testing.T, file string) [][2]string {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var out [][2]string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, _ := strings.Cut(line, ": ")
		out = append(out, [2]string{k, v})
	}
	return out
}

func withVar(vars [][2]string, name, value string) [][2]string {
	out := make([][2]string, 0, len(vars))
	for _, kv := range vars {
		if kv[0] == name {
			kv[1] = value
		}
		out = append(out, kv)
	}
	return out
}

// An APC Back-UPS ES 700 on usbhid-ups, variables from the NUT devices dumps library.
func TestNUTUPSPackage(t *testing.T) {
	vars := readUpsc(t, "testdata/nut-ups/apc-back-ups-es-700.txt")
	srv := startUPSD(t, "backups", vars)
	d := loadPackage(t, "nut-ups.yaml")

	keys := map[string]bool{}
	for _, s := range d.Settings {
		keys[s.Key] = true
	}
	if !keys["address"] || !keys["ups"] {
		t.Fatalf("standard settings missing: %+v", d.Settings)
	}

	res := Poll(context.Background(), d, Values{"address": srv.ln.Addr().String(), "ups": "backups"})
	if !res.Up {
		t.Fatalf("down: %+v", res.Requests)
	}
	for _, r := range res.Requests {
		if r.Error != "" || r.Warning != "" {
			t.Errorf("request %s: %q %q", r.ID, r.Error, r.Warning)
		}
	}
	// LOGOUT may still be on its way when the poll returns
	if cmds := srv.commands(); len(cmds) == 0 || len(cmds) > 2 || cmds[0] != "LIST VAR backups" || (len(cmds) == 2 && cmds[1] != "LOGOUT") {
		t.Errorf("commands %q – only LIST VAR and LOGOUT expected", cmds)
	}
	checks := []struct {
		name   string
		labels []string
		want   float64
	}{
		{"nut_ups_info", []string{"manufacturer", "APC", "model", "Back-UPS ES 700", "serial", "5B0811T33088", "firmware", "829.D2 .I", "driver", "usbhid-ups"}, 1},
		{"nut_ups_on_line", nil, 1},
		{"nut_ups_off", nil, 1},
		{"nut_ups_on_battery", nil, 0},
		{"nut_ups_low_battery", nil, 0},
		{"nut_ups_replace_battery", nil, 0},
		{"nut_ups_battery_charge_percent", nil, 100},
		{"nut_ups_battery_charge_low_percent", nil, 10},
		{"nut_ups_battery_runtime_seconds", nil, 2565},
		{"nut_ups_battery_runtime_low_seconds", nil, 120},
		{"nut_ups_battery_voltage_volts", nil, 13.6},
		{"nut_ups_load_percent", nil, 0},
		{"nut_ups_input_voltage_volts", nil, 220},
	}
	for _, c := range checks {
		if s, ok := sampleBy(res, c.name, c.labels...); !ok || s.Value != c.want {
			t.Errorf("%s %v = %v (found %v), want %v", c.name, c.labels, s.Value, ok, c.want)
		}
	}
	// this model reports no output voltage: no sample, no warning
	if _, ok := sampleBy(res, "nut_ups_output_voltage_volts"); ok {
		t.Error("output voltage must be missing")
	}

	// power failure with an old battery
	srv.set(withVar(withVar(vars, "ups.status", "OB DISCHRG LB RB"), "battery.runtime", "240"), "")
	res = Poll(context.Background(), d, Values{"address": srv.ln.Addr().String(), "ups": "backups"})
	for name, want := range map[string]float64{"nut_ups_on_line": 0, "nut_ups_on_battery": 1, "nut_ups_low_battery": 1,
		"nut_ups_replace_battery": 1, "nut_ups_charging": 0, "nut_ups_battery_runtime_seconds": 240} {
		if s, ok := sampleBy(res, name); !ok || s.Value != want {
			t.Errorf("on battery: %s = %v (found %v), want %v", name, s.Value, ok, want)
		}
	}

	// a wrong UPS name and a driver without data are reported clearly
	res = Poll(context.Background(), d, Values{"address": srv.ln.Addr().String(), "ups": "other"})
	if res.Up || !strings.Contains(res.Requests[0].Error, `does not know the UPS "other"`) {
		t.Errorf("unknown UPS: %+v", res.Requests)
	}
	srv.set(vars, "DATA-STALE")
	res = Poll(context.Background(), d, Values{"address": srv.ln.Addr().String(), "ups": "backups"})
	if res.Up || !strings.Contains(res.Requests[0].Error, "DATA-STALE") {
		t.Errorf("stale: %+v", res.Requests)
	}
}

func TestNUTProtocol(t *testing.T) {
	srv := startUPSD(t, "su700", [][2]string{
		{"ups.mfr", "APC"},
		{"ups.status", "OL"},
		{"outlet.1.desc", `Outlet #3 "rack" \ left`},
	})
	vars, err := nutListVars(context.Background(), &NUT{UPS: "su700"}, Values{"address": srv.ln.Addr().String()}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if vars["outlet.1.desc"] != `Outlet #3 "rack" \ left` || vars["ups.mfr"] != "APC" || len(vars) != 3 {
		t.Errorf("vars %q", vars)
	}

	// the UPS name cannot smuggle in further commands
	for _, name := range []string{"su700\nSET VAR su700 ups.delay.shutdown 1", "su 700", "", "a/b"} {
		if _, err := nutListVars(context.Background(), &NUT{UPS: name}, Values{"address": srv.ln.Addr().String()}, nil, nil); err == nil || !strings.Contains(err.Error(), "invalid UPS name") {
			t.Errorf("%q: %v", name, err)
		}
	}
	for _, c := range srv.commands() {
		if !strings.HasPrefix(c, "LIST VAR ") && c != "LOGOUT" {
			t.Errorf("unexpected command %q", c)
		}
	}
	for _, target := range []string{"", "host:0", "host/x", "user@host"} {
		if _, err := nutListVars(context.Background(), &NUT{Target: target, UPS: "su700"}, nil, nil, nil); err == nil || !strings.Contains(err.Error(), "invalid NUT server") {
			t.Errorf("target %q: %v", target, err)
		}
	}

	// a hostile server repeating one VAR line endlessly: the read stops after nutMaxLines lines
	repeat := "BEGIN LIST VAR x\n" + strings.Repeat("VAR x ups.status \"OL\"\n", nutMaxLines+10) + "END LIST VAR x\n"
	if _, err := nutReadList(bufio.NewReader(strings.NewReader(repeat)), "x"); err == nil || !strings.Contains(err.Error(), "longer than") {
		t.Errorf("repeated lines: %v", err)
	}
	// distinct variables beyond the limit
	var many strings.Builder
	many.WriteString("BEGIN LIST VAR x\n")
	for i := 0; i <= nutMaxVars; i++ {
		many.WriteString("VAR x v." + strconv.Itoa(i) + " \"1\"\n")
	}
	if _, err := nutReadList(bufio.NewReader(strings.NewReader(many.String())), "x"); err == nil || !strings.Contains(err.Error(), "variables") {
		t.Errorf("too many variables: %v", err)
	}

	for _, tc := range []struct{ line, name, value string }{
		{`ups.status "OL CHRG"`, "ups.status", "OL CHRG"},
		{`x ""`, "x", ""},
		{`x "a\"b\\c"`, "x", `a"b\c`},
	} {
		if n, v, ok := nutVar(tc.line); !ok || n != tc.name || v != tc.value {
			t.Errorf("%s: %q %q %v", tc.line, n, v, ok)
		}
	}
	for _, line := range []string{`x`, `x "open`, `x "a" b`, `x a`, `x "a\`} {
		if _, _, ok := nutVar(line); ok {
			t.Errorf("%s: accepted", line)
		}
	}
}

func TestNUTNode(t *testing.T) {
	n := nutNode{vars: map[string]string{"ups.status": "OB LB", "battery.charge": "12"}}
	for path, want := range map[string]string{"battery.charge": "12", "ups.status": "OB LB", "ups.status.OB": "1", "ups.status.LB": "1", "ups.status.OL": "0"} {
		c, ok := n.lookup(path)
		if !ok {
			t.Errorf("%s: not found", path)
			continue
		}
		if v, _ := c.text(); v != want {
			t.Errorf("%s = %q, want %q", path, v, want)
		}
	}
	if _, ok := n.lookup("battery.runtime"); ok {
		t.Error("unknown variable found")
	}
	if _, ok := (nutNode{vars: map[string]string{}}).lookup("ups.status.OL"); ok {
		t.Error("flags without ups.status must be missing")
	}
}

// The core polls NUT servers through the network guard like HTTP and SNMP.
func TestNUTGuard(t *testing.T) {
	srv := startUPSD(t, "ups", [][2]string{{"ups.status", "OL"}})
	stack, _ := netguard.ParseSubnets(netguard.DefaultStackSubnet)
	g := netguard.New(stack...)
	d := loadPackage(t, "nut-ups.yaml")
	res := PollWith(context.Background(), d, Values{"address": srv.ln.Addr().String(), "ups": "ups"}, g.DialContext)
	if res.Up || !strings.Contains(res.Requests[0].Error, "not allowed") {
		t.Fatalf("expected blocked: %+v", res.Requests)
	}
	if len(srv.commands()) != 0 {
		t.Error("the guard must block before anything is sent")
	}
}

func TestNUTValidation(t *testing.T) {
	base := `ironwatch: 1
id: nut-test
version: 1.0.0
name: NUT test
device:
  class: network
  collect:
    requests:
      - id: ups
`
	for _, tc := range []struct{ req, want string }{
		{"        nut: {}\n        metrics: [{name: x_charge, value: battery.charge}]", ""},
		{"        format: nut\n        metrics: [{name: x_charge, value: battery.charge}]", ""},
		{"        nut: {target: \"{{address}}:3494\", ups: myups}\n        metrics: [{name: x_charge, value: battery.charge}]", ""},
		{"        nut: {}\n        url: http://x\n        metrics: [{name: x_charge, value: battery.charge}]", "not used with NUT"},
		{"        nut: {}\n        metrics: [{name: x_charge, oid: 1.3.6.1.2.1.1.3.0}]", "value (a NUT variable"},
		{"        nut: {}\n        metrics: [{name: x_charge, value: battery.charge, each: x}]", "not used with NUT"},
		{"        nut: {}\n        metrics: []", "at least one metric"},
		{"        format: json\n        url: http://x\n        nut: {}\n        metrics: [{name: x_charge, value: a}]", "only with format nut"},
	} {
		m, err := Parse([]byte(base + tc.req + "\n"))
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: %v", tc.req, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: got %v, want %q", tc.req, err, tc.want)
		case tc.want == "" && !NetworkOf(m).NUT:
			t.Errorf("%s: network does not show NUT", tc.req)
		}
	}
	m, err := Parse([]byte(base + "        nut: {}\n        metrics: [{name: x_charge, value: battery.charge}]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !m.Device.DestinationSettings()["address"] {
		t.Error("the NUT server is a destination setting")
	}
	if n := NetworkOf(m); !n.InstanceAddress || n.SNMP {
		t.Errorf("network %+v", n)
	}
}
