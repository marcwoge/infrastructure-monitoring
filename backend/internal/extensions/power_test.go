// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

import (
	"context"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
)

// Power supply packages: UPS devices over SNMP (UPS-MIB, PowerNet-MIB, XUPS-MIB) against fake agents, and
// DSE generator controllers over Modbus against register images in testdata/dse-genset. All values are
// invented; the OIDs and registers are those of the MIBs and of the GenComm standard.

func snmpOID(oid, value string) gosnmp.SnmpPDU {
	return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.ObjectIdentifier, Value: value}
}

func snmpTicks(oid string, v uint32) gosnmp.SnmpPDU {
	return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.TimeTicks, Value: v}
}

type powerCase struct {
	name    string // also the host name in VictoriaMetrics
	file    string
	pdus    []gosnmp.SnmpPDU // SNMP packages
	regs    string           // Modbus packages: register image
	checks  []facilityCheck
	absent  []string // metrics that must not be there
	history []Sample // written two hours before the poll
	old     []Sample // written 40 days before the poll
	firing  []string // alert/subject
}

func upsMIBPDUs(source, load, runtimeMin, temp, test int, alarms ...string) []gosnmp.SnmpPDU {
	u := "1.3.6.1.2.1.33.1."
	pdus := []gosnmp.SnmpPDU{
		snmpStr(u+"1.1.0", "Example Power"), snmpStr(u+"1.2.0", "EX-3000"), snmpStr(u+"1.3.0", "2.1.0"),
		snmpInt(u+"2.1.0", 2), snmpInt(u+"2.2.0", 0), snmpInt(u+"2.3.0", runtimeMin), snmpInt(u+"2.4.0", 100),
		snmpInt(u+"2.5.0", 545), snmpInt(u+"2.7.0", temp),
		snmpInt(u+"4.1.0", source), snmpInt(u+"4.2.0", 500), snmpGauge(u+"6.1.0", uint(len(alarms))),
		snmpInt(u+"7.3.0", test),
		snmpInt(u+"3.3.1.2.1", 500), snmpInt(u+"3.3.1.3.1", 231),
		snmpInt(u+"4.4.1.2.1", 230), snmpInt(u+"4.4.1.3.1", 52), snmpInt(u+"4.4.1.4.1", 1100), snmpInt(u+"4.4.1.5.1", load),
	}
	for i, a := range alarms {
		idx := strconv.Itoa(i + 1)
		pdus = append(pdus, snmpOID(u+"6.2.1.2."+idx, "."+u+"6.3."+a), snmpTicks(u+"6.2.1.3."+idx, 1000))
	}
	return pdus
}

func powerSNMPCases() []powerCase {
	a := "1.3.6.1.4.1.318.1.1.1."
	x := "1.3.6.1.4.1.534.1."
	return []powerCase{
		{
			name: "ups-mib-fault", file: "ups-mib.yaml",
			// bypass, 95 % load, 5 minutes, 45 °C, self-test doneError, alarms battery bad (1) and on bypass (9)
			pdus: upsMIBPDUs(4, 95, 5, 45, 3, "1", "9"),
			checks: []facilityCheck{
				{"ups_on_bypass", nil, 1},
				{"ups_on_battery", nil, 0},
				{"ups_selftest_result", nil, 3},
				{"ups_selftest_failed", nil, 1},
				{"ups_alarm_battery_bad", []string{"alarm", "1"}, 1},
				{"ups_alarm_battery_bad", []string{"alarm", "2"}, 0},
				{"ups_battery_runtime_seconds", nil, 300},
				{"ups_battery_temperature_celsius", nil, 45},
			},
			firing: []string{"on_bypass/", "overload/", "load_high/", "runtime_short/", "battery_temperature_high/",
				"selftest_failed/", "replace_battery/", "alarms/"},
		},
		{
			name: "ups-mib-clean", file: "ups-mib.yaml",
			// on mains, 30 % load, 40 minutes, 25 °C, no test initiated, alarm table empty
			pdus:   upsMIBPDUs(3, 30, 40, 25, 6),
			checks: []facilityCheck{{"ups_selftest_failed", nil, 0}, {"ups_on_bypass", nil, 0}},
			absent: []string{"ups_alarm_battery_bad"},
		},
		{
			name: "apc-ups", file: "apc-ups.yaml",
			pdus: []gosnmp.SnmpPDU{
				snmpStr(a+"1.1.1.0", "Smart-UPS 1500"), snmpStr(a+"1.2.1.0", "UPS 09.3"), snmpStr(a+"1.2.3.0", "AS0000000000"),
				snmpInt(a+"2.1.1.0", 2), snmpGauge(a+"2.2.1.0", 100), snmpTicks(a+"2.2.3.0", 30000), snmpInt(a+"2.2.4.0", 1),
				snmpInt(a+"4.1.1.0", 9), snmpGauge(a+"4.2.3.0", 92),
				snmpGauge(a+"2.2.2.0", 255), // no battery temperature sensor
				snmpGauge(a+"3.2.1.0", 230), snmpGauge(a+"3.2.4.0", 50), snmpGauge(a+"4.2.1.0", 230), snmpGauge(a+"4.2.4.0", 6),
				snmpInt(a+"7.2.3.0", 1),
				snmpInt(a+"7.2.1.0", 5), snmpStr(a+"7.2.4.0", "11/02/2026"), snmpStr(a+"2.1.3.0", "03/15/2024"),
			},
			checks: []facilityCheck{
				{"apc_ups_on_bypass", nil, 1},
				{"apc_ups_on_battery", nil, 0},
				{"apc_ups_battery_runtime_seconds", nil, 300},
				{"apc_ups_selftest_schedule", nil, 5},
				{"apc_ups_selftest_info", []string{"last_test", "11/02/2026"}, 1},
				{"apc_ups_battery_info", []string{"replaced", "03/15/2024"}, 1},
			},
			firing: []string{"on_bypass/", "overload/", "load_high/", "runtime_short/", "selftest_disabled/"},
		},
		{
			name: "eaton-ups", file: "eaton-ups.yaml",
			pdus: []gosnmp.SnmpPDU{
				snmpStr(x+"1.1.0", "EATON"), snmpStr(x+"1.2.0", "Eaton 9PX 3000"), snmpStr(x+"1.3.0", "INV: 01.05.0007"),
				snmpStr(x+"1.6.0", "G000A00000"),
				snmpInt(x+"2.1.0", 420), snmpInt(x+"2.2.0", 70), snmpInt(x+"2.4.0", 40), snmpInt(x+"2.5.0", 2),
				snmpStr(x+"2.6.0", "05/20/2022"), snmpInt(x+"2.7.0", 2), snmpInt(x+"2.8.0", 2), snmpInt(x+"2.9.0", 1), snmpInt(x+"2.10.0", 2),
				snmpInt(x+"3.1.0", 0), snmpInt(x+"3.4.1.2.1", 0), snmpInt(x+"3.4.1.3.1", 0),
				snmpInt(x+"4.1.0", 50), snmpInt(x+"4.2.0", 500), snmpInt(x+"4.5.0", 5),
				snmpInt(x+"4.4.1.2.1", 230), snmpInt(x+"4.4.1.3.1", 6), snmpInt(x+"4.4.1.4.1", 1300),
				snmpInt(x+"6.1.0", 25),
				snmpGauge(x+"7.1.0", 2),
				snmpOID(x+"7.2.1.2.5", "."+x+"7.3"), snmpOID(x+"7.2.1.2.6", "."+x+"7.32"),
				snmpInt(x+"8.2.0", 3),
			},
			checks: []facilityCheck{
				{"eaton_ups_info", []string{"model", "Eaton 9PX 3000", "firmware", "INV: 01.05.0007"}, 1},
				{"eaton_ups_serial_info", []string{"serial", "G000A00000"}, 1},
				{"eaton_ups_battery_info", []string{"replaced", "05/20/2022"}, 1},
				{"eaton_ups_on_battery", nil, 1},
				{"eaton_ups_on_bypass", nil, 0},
				{"eaton_ups_battery_aged", nil, 1},
				{"eaton_ups_battery_failure", nil, 0},
				{"eaton_ups_selftest_failed", nil, 1},
				{"eaton_ups_alarm_charger_failed", []string{"alarm", "6"}, 1},
				{"eaton_ups_alarm_internal_failure", []string{"alarm", "6"}, 0},
				{"eaton_ups_output_power_watts", []string{"phase", "1"}, 1300},
				{"eaton_ups_output_frequency_hertz", nil, 50},
			},
			firing: []string{"on_battery/", "charge_low/", "runtime_short/", "replace_battery/", "selftest_failed/",
				"internal_failure/", "alarms/"},
		},
	}
}

func runTime(v float64) Sample { return Sample{Name: "dse_genset_run_time_seconds", Value: v} }

func mainsL1(v float64) Sample {
	return Sample{Name: "dse_genset_mains_voltage_volts", Value: v, Labels: map[string]string{"phase": "L1"}}
}

func powerModbusCases() []powerCase {
	return []powerCase{
		{
			name: "dse-fault", file: "dse-genset.yaml", regs: "fault.txt",
			checks: []facilityCheck{
				{"dse_genset_info", []string{"model_code", "1234", "serial", "12345678", "manufacturer_code", "1"}, 1},
				{"dse_genset_control_mode", nil, 2},
				{"dse_genset_not_auto", nil, 1},
				{"dse_genset_shutdown_alarm", nil, 1},
				{"dse_genset_electrical_trip", nil, 0},
				{"dse_genset_warning_alarm", nil, 1},
				{"dse_genset_flags_unimplemented", nil, 0},
				{"dse_genset_battery_voltage_volts", nil, 17},
				{"dse_genset_controlled_shutdown", nil, 1},
				{"dse_genset_generator_voltage_volts", []string{"phase", "L1"}, 230.1},
				{"dse_genset_mains_voltage_volts", []string{"phase", "L2"}, 429496729.5},
				{"dse_genset_power_watts", nil, 45000},
				{"dse_genset_maintenance_due_seconds", nil, -3600},
				{"dse_genset_run_time_seconds", nil, 3600000},
				{"dse_genset_starts", nil, 250},
			},
			// mains was there two hours ago, the 24 V battery was charged; the run time has not changed for 40 days
			history: []Sample{mainsL1(230.2), runTime(3600000), {Name: "dse_genset_battery_voltage_volts", Value: 27.2}},
			old:     []Sample{mainsL1(229.8), runTime(3600000)},
			firing: []string{"not_auto/", "shutdown/", "warning_alarm/", "fuel_low/", "battery_low/", "maintenance_due/",
				"mains_failure/", "generator_running/", "test_run_overdue/"},
		},
		{
			name: "dse-healthy", file: "dse-genset.yaml", regs: "healthy.txt",
			checks: []facilityCheck{
				{"dse_genset_not_auto", nil, 0},
				{"dse_genset_mains_voltage_volts", []string{"phase", "L3"}, 231.1},
				{"dse_genset_maintenance_due_seconds", nil, 2592000},
			},
			// the run time grew since 40 days ago: the engine ran recently
			history: []Sample{runTime(3600000)},
			old:     []Sample{runTime(3598200)},
		},
		{
			// the monthly load test: neither "not in AUTO" nor "generator running"
			name: "dse-load-test", file: "dse-genset.yaml", regs: "load-test.txt",
			checks: []facilityCheck{
				{"dse_genset_control_mode", nil, 3},
				{"dse_genset_not_auto", nil, 0},
				{"dse_genset_engine_speed_rpm", nil, 1500},
				{"dse_genset_power_watts", nil, 52000},
			},
		},
		{
			name: "dse-unimplemented", file: "dse-genset.yaml", regs: "unimplemented.txt",
			checks: []facilityCheck{
				{"dse_genset_control_mode", nil, 65535},
				{"dse_genset_not_auto", nil, 0},
				{"dse_genset_flags_unimplemented", nil, 1},
				{"dse_genset_coolant_temperature_celsius", nil, 32767},
				{"dse_genset_maintenance_due_seconds", nil, -1},
			},
			old: []Sample{runTime(4294967295)},
		},
	}
}

// readHoldingImage reads "<address> <value>" lines (decimal or 0x…) into 16-bit registers.
func readHoldingImage(t *testing.T, file string, table map[int]uint16) {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		a, v, _ := strings.Cut(line, " ")
		addr, err1 := strconv.ParseInt(a, 0, 32)
		val, err2 := strconv.ParseUint(strings.TrimSpace(v), 0, 16)
		if err1 != nil || err2 != nil {
			t.Fatalf("register image line %q", line)
		}
		table[int(addr)] = uint16(val)
	}
}

func pollPower(t *testing.T, c powerCase) Result {
	t.Helper()
	d := loadPackage(t, c.file)
	var res Result
	if c.regs != "" {
		srv := startModbus(t)
		readHoldingImage(t, "testdata/dse-genset/"+c.regs, srv.holding)
		res = Poll(context.Background(), d, Values{"address": srv.addr(), "unit": "1"})
		for _, r := range srv.requests() {
			if r.fc != 3 {
				t.Errorf("request %+v: only function 3 (read holding registers) expected", r)
			}
		}
	} else {
		agent := startAgent(t, "public", c.pdus...)
		res = Poll(context.Background(), d, Values{"address": agent.addr(), "snmp_version": "2c"})
	}
	if !res.Up {
		t.Fatalf("down: %+v", res.Requests)
	}
	return res
}

func allPowerCases() []powerCase { return append(powerSNMPCases(), powerModbusCases()...) }

func TestPowerPackages(t *testing.T) {
	for _, c := range allPowerCases() {
		t.Run(c.name, func(t *testing.T) {
			res := pollPower(t, c)
			for _, r := range res.Requests {
				// an empty alarm table is not a fault
				if r.Error != "" || r.Warning != "" {
					t.Errorf("request %s: %s %s", r.ID, r.Error, r.Warning)
				}
			}
			for _, ck := range c.checks {
				if s, ok := sampleBy(res, ck.name, ck.labels...); !ok || math.Abs(s.Value-ck.want) > 1e-6 {
					t.Errorf("%s %v = %v (found %v), want %v", ck.name, ck.labels, s.Value, ok, ck.want)
				}
			}
			for _, name := range c.absent {
				if _, ok := sampleBy(res, name); ok {
					t.Errorf("%s should not be there", name)
				}
			}
		})
	}
}

// The DSE package merges neighbouring registers of pages 3, 4 and 6 (only registers the standard defines,
// so no block runs into a reserved one); page 7 is read value by value.
func TestPowerDSEBlocks(t *testing.T) {
	srv := startModbus(t)
	readHoldingImage(t, "testdata/dse-genset/healthy.txt", srv.holding)
	res := Poll(context.Background(), loadPackage(t, "dse-genset.yaml"), Values{"address": srv.addr(), "unit": "1"})
	if !res.Up {
		t.Fatalf("down: %+v", res.Requests)
	}
	reqs := srv.requests()
	var blocks []string
	for _, r := range reqs {
		blocks = append(blocks, strconv.Itoa(r.start)+"+"+strconv.Itoa(r.qty))
	}
	if got := strings.Join(blocks, " "); got != "768+7 1024+14 1059+7 1536+2 1794+2 1798+2 1808+2" {
		t.Errorf("blocks %s", got)
	}
}

// TestPowerAlertsVictoriaMetrics evaluates the alert rules of the power packages on the samples of the fake
// devices and checks every view, chart and dashboard query (including the dashboard package "Power supply")
// in a VictoriaMetrics instance named by IRONWATCH_TEST_VM (see TestRedfishAlertsVictoriaMetrics).
func TestPowerAlertsVictoriaMetrics(t *testing.T) {
	vm := os.Getenv("IRONWATCH_TEST_VM")
	if vm == "" {
		t.Skip("IRONWATCH_TEST_VM not set")
	}
	run := strconv.FormatInt(time.Now().UnixNano(), 36)
	for _, c := range allPowerCases() {
		t.Run(c.name, func(t *testing.T) {
			d := loadPackage(t, c.file)
			res := pollPower(t, c)
			host := c.name + "-" + run
			if len(c.old) > 0 {
				importSamplesAt(t, vm, host, c.old, time.Now().Add(-40*24*time.Hour))
			}
			if len(c.history) > 0 {
				importSamplesAt(t, vm, host, c.history, time.Now().Add(-2*time.Hour))
			}
			importSamples(t, vm, host, res.Samples)
			var got []string
			for _, a := range d.Alerts {
				for _, subject := range evalAlert(t, vm, host, a) {
					got = append(got, a.ID+"/"+subject)
				}
			}
			sort.Strings(got)
			want := append([]string(nil), c.firing...)
			sort.Strings(want)
			if strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Errorf("firing:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
			}
			for _, f := range d.Views.Facts {
				vmQueryOK(t, vm, f.Query)
			}
			for _, ch := range d.Views.Charts {
				for _, s := range ch.Series {
					vmQueryOK(t, vm, s.Query)
				}
			}
		})
	}
	// a UPS of a package version without the bypass series still shows up in the dashboard
	legacy := "legacy-ups-" + run
	importSamples(t, vm, legacy, []Sample{{Name: "apc_ups_on_battery", Value: 0}})
	t.Run("legacy UPS", func(t *testing.T) {
		raw, err := os.ReadFile("../../../extensions/power-supply.yaml")
		if err != nil {
			t.Fatal(err)
		}
		m, err := Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range m.Dashboards[0].Panels {
			if p.Type == "table" && strings.Contains(p.Query, "on_battery") {
				if got := evalAlert(t, vm, legacy, Alert{ID: "source", Query: p.Query, Condition: "above", Threshold: -1, Subject: "host"}); len(got) != 1 {
					t.Errorf("%v: legacy UPS missing (%v)", p.Title, got)
				}
			}
		}
	})
	for _, file := range []string{"power-supply.yaml", "ups-mib.yaml", "apc-ups.yaml", "eaton-ups.yaml", "nut-ups.yaml", "dse-genset.yaml"} {
		t.Run("dashboards "+file, func(t *testing.T) {
			raw, err := os.ReadFile("../../../extensions/" + file)
			if err != nil {
				t.Fatal(err)
			}
			m, err := Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			for _, db := range m.Dashboards {
				for _, p := range db.Panels {
					if p.Query != "" {
						if n := vmQueryOK(t, vm, p.Query); n == 0 && p.Type == "table" && file != "nut-ups.yaml" {
							t.Errorf("%v: no rows", p.Title)
						}
					}
					for _, s := range p.Series {
						if vmQueryOK(t, vm, s.Query) == 0 && file != "nut-ups.yaml" {
							t.Errorf("%v: no series", p.Title)
						}
					}
				}
			}
		})
	}
}
