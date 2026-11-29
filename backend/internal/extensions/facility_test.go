// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
)

// Facility packages (room sensors and PDUs) against fake SNMP agents built from the tables of
// ENTITY-SENSOR-MIB, PowerNet-MIB (uio, rPDU2) and EATON-EPDU-MIB. The values are invented.

func snmpStr(oid, s string) gosnmp.SnmpPDU {
	return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.OctetString, Value: []byte(s)}
}

func snmpInt(oid string, v int) gosnmp.SnmpPDU {
	return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Integer, Value: v}
}

func snmpGauge(oid string, v uint) gosnmp.SnmpPDU {
	return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Gauge32, Value: v}
}

type facilityCheck struct {
	name   string
	labels []string
	want   float64
}

type facilityCase struct {
	file    string
	pdus    []gosnmp.SnmpPDU
	checks  []facilityCheck
	history []Sample // written two hours before the poll (for rules that look back)
	firing  []string // alert/subject
}

func entitySensorCase() facilityCase {
	v, n := "1.3.6.1.2.1.99.1.1.1.", "1.3.6.1.2.1.47.1.1.1.1.7."
	var pdus []gosnmp.SnmpPDU
	// index, type, scale, precision, value, status, name
	for _, s := range []struct {
		idx                                  string
		typ, scale, precision, value, status int
		name                                 string
	}{
		{"1001", 8, 9, 1, 312, 1, "Room temperature"}, // 31.2 °C
		{"1002", 9, 9, 0, 85, 1, "Room humidity"},
		{"1003", 12, 9, 0, 1, 1, "Water leak floor"},
		{"1004", 12, 9, 0, 1, 1, "Door front"},
		{"1005", 12, 9, 0, 2, 1, "Smoke detector"},
		{"1006", 8, 8, 0, 36500, 1, "Rack 3 exhaust"}, // milli: 36.5 °C
		{"1007", 8, 9, 0, 0, 2, "Probe 2"},            // unavailable
		{"1008", 9, 9, 0, 40, 1, "Hall humidity"},
		{"1009", 9, 9, 0, 0, 2, "Humidity 2"},                          // unavailable, reads 0: only "not answering"
		{"1010", 8, 9, 0, 61, 1, "CPU"},                                // switch internals: no room rule
		{"1011", 8, 9, 1, 452, 1, "Te1/0/1 Module Temperature Sensor"}, // transceiver, 45.2 °C
		{"1012", 8, 9, 0, 33, 1, "Temperature 2"},                      // default name of a sensor box
		{"1013", 12, 9, 0, 1, 1, "Firewall 1 power"},                   // not smoke
		{"1014", 12, 9, 0, 1, 1, "Cabinet fan"},                        // not a door
		{"1015", 12, 9, 0, 1, 1, "Feuchte Keller"},                     // not water
		{"1016", 12, 9, 0, 1, 1, "Leckage Keller"},
		{"1017", 12, 9, 0, 1, 1, "Türkontakt Rack 2"},
		{"1018", 12, 9, 0, 1, 2, "Water sensor 2"}, // unavailable: no water alarm
		{"1019", 8, 9, 0, 40, 2, "Room probe 2"},   // unavailable: no temperature alarm
	} {
		pdus = append(pdus,
			snmpInt(v+"1."+s.idx, s.typ), snmpInt(v+"2."+s.idx, s.scale), snmpInt(v+"3."+s.idx, s.precision),
			snmpInt(v+"4."+s.idx, s.value), snmpInt(v+"5."+s.idx, s.status), snmpStr(v+"6."+s.idx, ""),
			snmpStr(n+s.idx, s.name))
	}
	return facilityCase{
		file: "entity-sensor.yaml",
		pdus: pdus,
		checks: []facilityCheck{
			{"entity_sensor_raw", []string{"sensor", "1001", "name", "Room temperature", "sensor_type", "8"}, 312},
			{"entity_sensor_precision", []string{"sensor", "1001"}, 1},
			{"entity_sensor_scale_exponent", []string{"sensor", "1006"}, -3},
			{"entity_sensor_scale_exponent", []string{"sensor", "1001"}, 0},
			{"entity_sensor_status", []string{"sensor", "1007", "name", "Probe 2"}, 2},
		},
		firing: []string{
			"temperature_warning/Room temperature #1001", "temperature_warning/Rack 3 exhaust #1006",
			"temperature_critical/Rack 3 exhaust #1006", "humidity_high/Room humidity #1002",
			"water/Water leak floor #1003", "door_open/Door front #1004", "sensor_failed/Probe 2 #1007",
			"sensor_failed/Humidity 2 #1009", "temperature_warning/Temperature 2 #1012", "water/Leckage Keller #1016",
			"door_open/Türkontakt Rack 2 #1017", "sensor_failed/Water sensor 2 #1018", "sensor_failed/Room probe 2 #1019",
		},
	}
}

func apcEnvironmentCase() facilityCase {
	s, c := "1.3.6.1.4.1.318.1.1.25.1.2.1.", "1.3.6.1.4.1.318.1.1.25.2.2.1."
	pdus := []gosnmp.SnmpPDU{
		// sensors: port.sensor
		snmpInt(s+"1.1.1", 1), snmpInt(s+"1.2.1", 2), snmpInt(s+"2.1.1", 1), snmpInt(s+"2.2.1", 1),
		snmpStr(s+"3.1.1", "Port 1 Temp 1"), snmpStr(s+"3.2.1", "Port 2 Temp 1"),
		snmpStr(s+"4.1.1", "Rack 1"), snmpStr(s+"4.2.1", "Rack 2"),
		snmpInt(s+"6.1.1", 32), snmpInt(s+"6.2.1", -1),
		snmpInt(s+"7.1.1", 45), snmpInt(s+"7.2.1", -1),
		snmpInt(s+"9.1.1", 2), snmpInt(s+"9.2.1", 4),
		snmpInt(s+"10.1.1", 2), snmpInt(s+"10.2.1", 3),
	}
	for _, k := range []struct {
		idx                string
		name               string
		state, alarm, comm int
	}{
		{"1.1", "Water leak", 2, 3, 2},
		{"1.2", "Door rack 1", 2, 2, 2},
		{"1.3", "Generator running", 1, 1, 2},
		{"1.4", "Fire panel", 1, 1, 2},
		{"1.5", "Firewall power", 1, 2, 2}, // general contact alarm, not smoke
		{"1.6", "Rauchmelder Flur", 2, 3, 2},
	} {
		port, id, _ := strings.Cut(k.idx, ".")
		pi, _ := strconv.Atoi(port)
		ii, _ := strconv.Atoi(id)
		pdus = append(pdus, snmpInt(c+"1."+k.idx, pi), snmpInt(c+"2."+k.idx, ii), snmpStr(c+"3."+k.idx, k.name),
			snmpStr(c+"4."+k.idx, "Room 1"), snmpInt(c+"5."+k.idx, k.state), snmpInt(c+"6."+k.idx, k.alarm), snmpInt(c+"7."+k.idx, k.comm))
	}
	return facilityCase{
		file: "apc-environment.yaml",
		pdus: pdus,
		checks: []facilityCheck{
			{"apc_env_temperature_celsius", []string{"name", "Port 1 Temp 1", "port", "1", "sensor", "1", "location", "Rack 1"}, 32},
			{"apc_env_humidity_percent", []string{"name", "Port 1 Temp 1"}, 45},
			{"apc_env_sensor_comm_lost", []string{"name", "Port 2 Temp 1"}, 1},
			{"apc_env_sensor_comm_lost", []string{"name", "Port 1 Temp 1"}, 0},
			{"apc_env_contact_alarm", []string{"name", "Water leak"}, 1},
			{"apc_env_contact_alarm", []string{"name", "Generator running"}, 0},
			{"apc_env_contact_closed", []string{"name", "Generator running"}, 1},
			{"apc_env_contact_closed", []string{"name", "Door rack 1"}, 0},
		},
		firing: []string{
			"temperature_warning/Port 1 Temp 1", "water/Water leak", "door_open/Door rack 1", "sensor_lost/Port 2 Temp 1",
			"contact_alarm/Firewall power", "smoke/Rauchmelder Flur",
		},
	}
}

func apcRPDUCase() facilityCase {
	r := "1.3.6.1.4.1.318.1.1.26."
	pdus := []gosnmp.SnmpPDU{
		// ident, device properties and status (PDU 1 of the chain, row 1)
		snmpInt(r+"2.1.2.1", 1), snmpStr(r+"2.1.3.1", "pdu-a1"), snmpStr(r+"2.1.6.1", "v6.9.6"),
		snmpStr(r+"2.1.8.1", "AP8853"), snmpStr(r+"2.1.9.1", "ZA0000000001"),
		snmpInt(r+"4.2.1.2.1", 1), snmpInt(r+"4.2.1.7.1", 3), snmpInt(r+"4.2.1.12.1", 16),
		snmpInt(r+"4.3.1.2.1", 1), snmpInt(r+"4.3.1.4.1", 3), snmpInt(r+"4.3.1.5.1", 123), snmpInt(r+"4.3.1.9.1", 45678),
		snmpInt(r+"4.3.1.16.1", 130), snmpInt(r+"4.3.1.17.1", 95),
	}
	for i, cur := range []int{140, 60, 20} { // phases: 14 A, 6 A, 2 A
		idx := strconv.Itoa(i + 1)
		state := 2
		if i == 0 {
			state = 3
		}
		pdus = append(pdus, snmpInt(r+"6.3.1.2."+idx, 1), snmpInt(r+"6.3.1.3."+idx, i+1), snmpInt(r+"6.3.1.4."+idx, state),
			snmpInt(r+"6.3.1.5."+idx, cur), snmpInt(r+"6.3.1.6."+idx, 230), snmpInt(r+"6.3.1.7."+idx, cur*23/100))
	}
	for i, b := range []struct{ cur, state int }{{150, 4}, {30, 2}} { // banks: 15 A, 3 A of 16 A
		idx := strconv.Itoa(i + 1)
		pdus = append(pdus, snmpInt(r+"8.2.1.2."+idx, 1), snmpInt(r+"8.2.1.3."+idx, i+1), snmpInt(r+"8.2.1.5."+idx, 16),
			snmpInt(r+"8.3.1.2."+idx, 1), snmpInt(r+"8.3.1.3."+idx, i+1), snmpInt(r+"8.3.1.4."+idx, b.state), snmpInt(r+"8.3.1.5."+idx, b.cur))
	}
	for i, state := range []int{2, 1, 1} { // outlets: on, off, off
		idx := strconv.Itoa(i + 1)
		name := fmt.Sprintf("server-%d", i+1)
		pdus = append(pdus, snmpInt(r+"9.2.3.1.2."+idx, 1), snmpStr(r+"9.2.3.1.3."+idx, name), snmpInt(r+"9.2.3.1.4."+idx, i+1), snmpInt(r+"9.2.3.1.5."+idx, state),
			snmpInt(r+"9.4.3.1.2."+idx, 1), snmpStr(r+"9.4.3.1.3."+idx, name), snmpInt(r+"9.4.3.1.4."+idx, i+1),
			snmpInt(r+"9.4.3.1.6."+idx, 10*(state-1)), snmpInt(r+"9.4.3.1.11."+idx, 1000+i))
	}
	pdus = append(pdus,
		// temperature/humidity probe: 36.5 °C, 15 %RH
		snmpInt(r+"10.2.2.1.2.1", 1), snmpStr(r+"10.2.2.1.3.1", "Rack 12 inlet"), snmpInt(r+"10.2.2.1.4.1", 1),
		snmpInt(r+"10.2.2.1.5.1", 2), snmpInt(r+"10.2.2.1.6.1", 2), snmpInt(r+"10.2.2.1.8.1", 365), snmpInt(r+"10.2.2.1.10.1", 15),
	)
	for i, d := range []struct {
		name             string
		typ, comm, alarm int
	}{
		{"Leak under floor", 7, 2, 2},
		{"Rear door", 2, 2, 1},
		{"Smoke", 3, 3, 1},
	} {
		idx := strconv.Itoa(i + 1)
		pdus = append(pdus, snmpInt(r+"10.4.2.1.2."+idx, 1), snmpStr(r+"10.4.2.1.3."+idx, d.name), snmpInt(r+"10.4.2.1.4."+idx, i+1),
			snmpInt(r+"10.4.2.1.5."+idx, d.typ), snmpInt(r+"10.4.2.1.6."+idx, d.comm), snmpInt(r+"10.4.2.1.7."+idx, 2), snmpInt(r+"10.4.2.1.8."+idx, d.alarm))
	}
	on := func(outlet string) Sample {
		return Sample{Name: "apc_rpdu_outlet_on", Value: 1, Labels: map[string]string{"pdu": "1", "outlet": outlet, "name": "server-" + outlet}}
	}
	return facilityCase{
		file: "apc-rpdu.yaml",
		pdus: pdus,
		checks: []facilityCheck{
			{"apc_rpdu_info", []string{"pdu", "1", "name", "pdu-a1", "model", "AP8853", "serial", "ZA0000000001", "firmware", "v6.9.6"}, 1},
			{"apc_rpdu_power_watts", []string{"pdu", "1"}, 1230},
			{"apc_rpdu_energy_wh", []string{"pdu", "1"}, 4567800},
			{"apc_rpdu_power_factor", []string{"pdu", "1"}, 0.95},
			{"apc_rpdu_phase_current_amperes", []string{"pdu", "1", "phase", "1"}, 14},
			{"apc_rpdu_phase_rating_amperes", []string{"pdu", "1"}, 16},
			{"apc_rpdu_bank_current_amperes", []string{"pdu", "1", "bank", "1"}, 15},
			{"apc_rpdu_bank_breaker_rating_amperes", []string{"pdu", "1", "bank", "2"}, 16},
			{"apc_rpdu_outlet_on", []string{"outlet", "1", "name", "server-1"}, 1},
			{"apc_rpdu_outlet_on", []string{"outlet", "2"}, 0},
			{"apc_rpdu_outlet_current_amperes", []string{"outlet", "1"}, 1},
			{"apc_rpdu_outlet_energy_wh", []string{"outlet", "3"}, 100200},
			{"apc_rpdu_sensor_temperature_celsius", []string{"name", "Rack 12 inlet", "sensor_type", "2"}, 36.5},
			{"apc_rpdu_contact_alarm", []string{"name", "Leak under floor", "sensor_type", "7"}, 1},
			{"apc_rpdu_contact_comm_lost", []string{"name", "Smoke"}, 1},
		},
		history: []Sample{on("1"), on("2")}, // outlet 2 was on, outlet 3 never
		firing: []string{
			"phase_load_high/1 phase 1", "bank_load_high/1 bank 1", "overload/1 bank 1", "phase_imbalance/1",
			"outlet_off/1 outlet 2", "temperature_warning/Rack 12 inlet", "temperature_critical/Rack 12 inlet",
			"humidity_low/Rack 12 inlet", "water/Leak under floor", "sensor_lost/Smoke",
		},
	}
}

func eatonEPDUCase() facilityCase {
	e := "1.3.6.1.4.1.534.6.6.7."
	pdus := []gosnmp.SnmpPDU{
		snmpStr(e+"1.2.1.2.0", "ePDU G3 Metered Input"), snmpStr(e+"1.2.1.3.0", "EMA000-00"), snmpStr(e+"1.2.1.4.0", "A000000000"),
		snmpStr(e+"1.2.1.5.0", "04.01.0002"), snmpStr(e+"1.2.1.6.0", "rack-7-a"), snmpInt(e+"1.2.1.30.0", 0),
		snmpInt(e+"3.1.1.3.0.1", 500),
		snmpInt(e+"3.5.1.3.0.1", 7000), snmpInt(e+"3.5.1.4.0.1", 6800), snmpGauge(e+"3.5.1.5.0.1", 1234567), snmpInt(e+"3.5.1.7.0.1", 971),
	}
	for i, p := range []struct {
		cur, load int
	}{{13500, 84}, {9000, 56}, {8000, 90}} {
		idx := "0.1." + strconv.Itoa(i+1)
		designator := "L" + strconv.Itoa(i+1)
		if i == 2 {
			designator = "" // some firmware leaves it empty: the queries fall back to the measurement type
		}
		pdus = append(pdus, snmpInt(e+"3.3.1.2."+idx, 3+i), snmpInt(e+"3.3.1.3."+idx, 16000), snmpInt(e+"3.3.1.4."+idx, p.cur),
			snmpInt(e+"3.3.1.11."+idx, p.load), snmpStr(e+"3.3.1.12."+idx, designator),
			snmpInt(e+"3.2.1.2."+idx, 2+i), snmpInt(e+"3.2.1.3."+idx, 230100))
	}
	for i, g := range []struct {
		cur, load, breaker int
	}{{13000, 81, 1}, {2000, 12, 1}, {0, 0, 2}} {
		idx := "0." + strconv.Itoa(i+1)
		id := string(rune('A' + i))
		pdus = append(pdus, snmpStr(e+"5.1.1.2."+idx, id), snmpStr(e+"5.1.1.3."+idx, "Breaker "+id), snmpInt(e+"5.1.1.4."+idx, 1),
			snmpInt(e+"5.1.1.5."+idx, g.breaker), snmpInt(e+"5.4.1.2."+idx, 16000), snmpInt(e+"5.4.1.3."+idx, g.cur),
			snmpInt(e+"5.4.1.10."+idx, g.load), snmpGauge(e+"5.5.1.4."+idx, uint(1000*(i+1))))
	}
	for i, state := range []int{1, 0, 2, 3} { // on, off, pendingOff, pendingOn
		idx := "0." + strconv.Itoa(i+1)
		pdus = append(pdus, snmpStr(e+"6.1.1.2."+idx, strconv.Itoa(i+1)), snmpStr(e+"6.1.1.3."+idx, fmt.Sprintf("server-%d", i+1)),
			snmpInt(e+"6.4.1.3."+idx, 500*(i+1)), snmpInt(e+"6.5.1.3."+idx, 110*(i+1)), snmpGauge(e+"6.5.1.4."+idx, uint(20000+i)),
			snmpInt(e+"6.6.1.2."+idx, state))
	}
	on := func(row, outlet string) Sample {
		return Sample{Name: "eaton_epdu_outlet_on", Value: 1, Labels: map[string]string{"row": row, "outlet": outlet, "name": "server-" + outlet}}
	}
	return facilityCase{
		file: "eaton-epdu.yaml",
		pdus: pdus,
		checks: []facilityCheck{
			{"eaton_epdu_info", []string{"unit", "0", "model", "ePDU G3 Metered Input", "serial", "A000000000", "name", "rack-7-a"}, 1},
			{"eaton_epdu_comm_lost", []string{"unit", "0"}, 0},
			{"eaton_epdu_input_current_amperes", []string{"row", "0.1.1", "phase", "L1", "meas", "3"}, 13.5},
			{"eaton_epdu_input_current_rating_amperes", []string{"phase", "L2"}, 16},
			{"eaton_epdu_input_load_percent", []string{"phase", "L1"}, 84},
			{"eaton_epdu_input_voltage_volts", []string{"row", "0.1.2", "meas", "3"}, 230.1},
			{"eaton_epdu_input_frequency_hertz", []string{"row", "0.1"}, 50},
			{"eaton_epdu_power_watts", []string{"row", "0.1"}, 6800},
			{"eaton_epdu_power_factor", []string{"row", "0.1"}, 0.971},
			{"eaton_epdu_energy_wh", []string{"row", "0.1"}, 1234567},
			{"eaton_epdu_group_breaker_status", []string{"group", "C", "name", "Breaker C", "group_type", "1"}, 2},
			{"eaton_epdu_group_current_amperes", []string{"group", "A"}, 13},
			{"eaton_epdu_outlet_power_watts", []string{"outlet", "2", "name", "server-2"}, 220},
			{"eaton_epdu_outlet_on", []string{"outlet", "1"}, 1},
			{"eaton_epdu_outlet_on", []string{"outlet", "2"}, 0},
			{"eaton_epdu_outlet_on", []string{"outlet", "3"}, 1},
			{"eaton_epdu_outlet_on", []string{"outlet", "4"}, 0},
		},
		history: []Sample{on("0.1", "1"), on("0.2", "2"), on("0.3", "3")}, // outlet 4 was never on
		firing: []string{
			"phase_load_high/L1 #0.1.1", "phase_load_high/L3 #0.1.3", "breaker_load_high/A #0.1", "breaker_off/C #0.3", "phase_imbalance/0.1", "outlet_off/2 #0.2",
		},
	}
}

func facilityCases() []facilityCase {
	return []facilityCase{entitySensorCase(), apcEnvironmentCase(), apcRPDUCase(), eatonEPDUCase()}
}

func pollFacility(t *testing.T, c facilityCase) Result {
	t.Helper()
	agent := startAgent(t, "public", c.pdus...)
	res := Poll(context.Background(), loadPackage(t, c.file), Values{"address": agent.addr(), "snmp_version": "2c"})
	if !res.Up {
		t.Fatalf("down: %+v", res.Requests)
	}
	return res
}

func TestFacilityPackages(t *testing.T) {
	for _, c := range facilityCases() {
		t.Run(c.file, func(t *testing.T) {
			res := pollFacility(t, c)
			for _, r := range res.Requests {
				if r.Error != "" || r.Warning != "" {
					t.Errorf("request %s: %s %s", r.ID, r.Error, r.Warning)
				}
			}
			for _, ck := range c.checks {
				if s, ok := sampleBy(res, ck.name, ck.labels...); !ok || math.Abs(s.Value-ck.want) > 1e-9 {
					t.Errorf("%s %v = %v (found %v), want %v", ck.name, ck.labels, s.Value, ok, ck.want)
				}
			}
		})
	}
}

// The optional requests stay optional: a PDU that only has the required tables is up.
func TestFacilityPDUsMinimal(t *testing.T) {
	r := "1.3.6.1.4.1.318.1.1.26."
	agent := startAgent(t, "public",
		snmpInt(r+"2.1.2.1", 1), snmpStr(r+"2.1.3.1", "pdu"), snmpStr(r+"2.1.6.1", "v6"), snmpStr(r+"2.1.8.1", "AP7900B"), snmpStr(r+"2.1.9.1", "X"),
		snmpInt(r+"4.3.1.2.1", 1), snmpInt(r+"4.3.1.4.1", 2), snmpInt(r+"4.3.1.5.1", -1), snmpInt(r+"4.3.1.9.1", -1),
		snmpInt(r+"6.3.1.2.1", 1), snmpInt(r+"6.3.1.3.1", 1), snmpInt(r+"6.3.1.4.1", 2), snmpInt(r+"6.3.1.5.1", 42),
	)
	res := Poll(context.Background(), loadPackage(t, "apc-rpdu.yaml"), Values{"address": agent.addr(), "snmp_version": "2c"})
	if !res.Up {
		t.Fatalf("apc-rpdu down: %+v", res.Requests)
	}
	if s, ok := sampleBy(res, "apc_rpdu_phase_current_amperes", "phase", "1"); !ok || s.Value != 4.2 {
		t.Errorf("phase current: %+v", res.Samples)
	}
}

// TestFacilityAlertsVictoriaMetrics evaluates the alert rules of the facility packages on the samples
// of the fake devices, and checks that every view, chart and dashboard query is accepted, in a
// VictoriaMetrics instance named by IRONWATCH_TEST_VM (see TestRedfishAlertsVictoriaMetrics).
func TestFacilityAlertsVictoriaMetrics(t *testing.T) {
	vm := os.Getenv("IRONWATCH_TEST_VM")
	if vm == "" {
		t.Skip("IRONWATCH_TEST_VM not set")
	}
	run := strconv.FormatInt(time.Now().UnixNano(), 36)
	for _, c := range facilityCases() {
		t.Run(c.file, func(t *testing.T) {
			d := loadPackage(t, c.file)
			res := pollFacility(t, c)
			host := strings.TrimSuffix(c.file, ".yaml") + "-" + run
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
	t.Run("power-room.yaml", func(t *testing.T) {
		raw, err := os.ReadFile("../../../extensions/power-room.yaml")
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
					if n := vmQueryOK(t, vm, p.Query); n == 0 && p.Type == "table" {
						t.Errorf("%v: no rows", p.Title)
					}
				}
				for _, s := range p.Series {
					if vmQueryOK(t, vm, s.Query) == 0 {
						t.Errorf("%v: no series", p.Title)
					}
				}
			}
		}
	})
}

// importSamplesAt writes samples with a timestamp, like importSamples.
func importSamplesAt(t *testing.T, vm, host string, samples []Sample, at time.Time) {
	t.Helper()
	var b strings.Builder
	esc := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)
	for _, s := range samples {
		parts := []string{`tenant="test"`, `site="lab"`, `host="` + esc.Replace(host) + `"`}
		for k, v := range s.Labels {
			parts = append(parts, k+`="`+esc.Replace(v)+`"`)
		}
		fmt.Fprintf(&b, "%s{%s} %g %d\n", s.Name, strings.Join(parts, ","), s.Value, at.UnixMilli())
	}
	resp, err := http.Post(vm+"/api/v1/import/prometheus", "text/plain", strings.NewReader(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
}

// vmQueryOK runs an instant query and fails the test if VictoriaMetrics rejects it; it returns the
// number of series in the result.
func vmQueryOK(t *testing.T, vm, query string) int {
	t.Helper()
	resp, err := http.Get(vm + "/api/v1/query?" + url.Values{"query": {query}, "nocache": {"1"}}.Encode())
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out struct {
		Status, Error string
		Data          struct{ Result []json.RawMessage }
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || out.Status != "success" {
		t.Errorf("query %q: %v %s", query, err, out.Error)
	}
	return len(out.Data.Result)
}
