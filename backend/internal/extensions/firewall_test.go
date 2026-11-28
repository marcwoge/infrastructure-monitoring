// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/gosnmp/gosnmp"
)

// OPNsense 25.7 REST API; the responses follow the controllers and configd scripts of opnsense/core.
func TestOPNsensePackage(t *testing.T) {
	files := map[string]string{
		"/api/diagnostics/system/system_information": "system_information.json",
		"/api/diagnostics/system/system_resources":   "system_resources.json",
		"/api/diagnostics/system/system_disk":        "system_disk.json",
		"/api/diagnostics/firewall/pf_states":        "pf_states.json",
		"/api/routes/gateway/status":                 "gateway_status.json",
		"/api/core/service/search":                   "service_search.json",
		"/api/diagnostics/traffic/interface":         "traffic_interface.json",
		"/api/diagnostics/interface/get_vip_status":  "vip_status.json",
		"/api/ipsec/sessions/search_phase1":          "ipsec_phase1.json",
		"/api/wireguard/service/show":                "wireguard_show.json",
		"/api/openvpn/service/search_sessions":       "openvpn_sessions.json",
		"/api/diagnostics/activity/get_activity":     "activity.json",
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if user, pass, ok := r.BasicAuth(); !ok || user != "monitor-key" || pass != "monitor-secret" {
			http.Error(w, `{"status":401,"message":"Authentication Failed"}`, http.StatusUnauthorized)
			return
		}
		f, ok := files[r.URL.Path]
		if !ok || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		data, err := os.ReadFile("testdata/opnsense/" + f)
		if err != nil {
			t.Error(err)
		}
		w.Header().Set("Content-Type", "application/json; charset=UTF-8")
		_, _ = w.Write(data)
	}))
	defer srv.Close()
	d := loadPackage(t, "opnsense.yaml")

	res := Poll(context.Background(), d, Values{"url": srv.URL, "api_key": "monitor-key", "api_secret": "monitor-secret", "skip_tls_verify": "true"})
	if !res.Up {
		t.Fatalf("down: %+v", res.Requests)
	}
	for _, r := range res.Requests {
		if r.Error != "" || r.Warning != "" {
			t.Errorf("request %s: %s %s", r.ID, r.Error, r.Warning)
		}
	}
	checks := []struct {
		name   string
		labels []string
		want   float64
	}{
		{"opnsense_info", []string{"version", "OPNsense 25.7.8-amd64", "hostname", "fw01.example.local"}, 1},
		{"opnsense_update_available", nil, 1},
		{"opnsense_memory_total_bytes", nil, 8482398208},
		{"opnsense_memory_used_bytes", nil, 5242880000},
		{"opnsense_memory_arc_bytes", nil, 3145728000},
		{"opnsense_filesystem_used_percent", []string{"mountpoint", "/", "type", "zfs"}, 3},
		{"opnsense_pf_states", nil, 1532},
		{"opnsense_pf_states_limit", nil, 1630000},
		{"opnsense_gateway_up", []string{"gateway", "WAN_DHCP"}, 1},
		{"opnsense_gateway_up", []string{"gateway", "WAN2_PPPOE"}, 0},
		{"opnsense_gateway_up", []string{"gateway", "LTE_GW"}, 1},
		{"opnsense_gateway_degraded", []string{"gateway", "LTE_GW"}, 1},
		{"opnsense_gateway_degraded", []string{"gateway", "WAN_DHCP"}, 0},
		{"opnsense_gateway_info", []string{"gateway", "WAN2_PPPOE", "status", "down", "address", "198.51.100.1"}, 1},
		{"opnsense_gateway_delay_ms", []string{"gateway", "WAN_DHCP"}, 8.4},
		{"opnsense_gateway_delay_ms", []string{"gateway", "LTE_GW"}, 243.7},
		{"opnsense_gateway_loss_percent", []string{"gateway", "LTE_GW"}, 12.5},
		{"opnsense_gateway_loss_percent", []string{"gateway", "WAN2_PPPOE"}, 100},
		{"opnsense_service_running", []string{"service", "unbound", "description", "Unbound DNS"}, 1},
		{"opnsense_service_running", []string{"service", "openvpn/1"}, 0},
		{"opnsense_interface_receive_bytes_total", []string{"interface", "LAN", "device", "igc1"}, 61234567890},
		{"opnsense_interface_receive_errors_total", []string{"interface", "WAN"}, 17},
		{"opnsense_interface_link_up", []string{"interface", "WAN"}, 1},
		{"opnsense_interface_link_up", []string{"interface", "DMZ"}, 0},
		{"opnsense_carp_vip_status", []string{"interface", "LAN", "vhid", "1", "address", "10.0.0.1", "mode", "carp"}, 3},
		{"opnsense_carp_vip_status", []string{"interface", "WAN"}, 2},
		{"opnsense_carp_demotion", nil, 0},
		{"opnsense_carp_maintenance", nil, 0},
		{"opnsense_ipsec_connected", []string{"tunnel", "con1", "description", "Branch office"}, 1},
		{"opnsense_ipsec_connected", []string{"tunnel", "con2", "description", ""}, 0},
		{"opnsense_wireguard_peer_online", []string{"peer", "Branch", "server", "HQ", "type", "peer"}, 1},
		{"opnsense_wireguard_peer_online", []string{"peer", "Laptop", "type", "peer"}, 0},
		{"opnsense_openvpn_connected", []string{"connection", "To datacenter", "role", "client"}, 1},
		{"opnsense_openvpn_connected", []string{"connection", "Road warriors", "user", "alice", "is_client", "true"}, 1},
		{"opnsense_cpu_idle_percent", nil, 92.2},
	}
	for _, c := range checks {
		if s, ok := sampleBy(res, c.name, c.labels...); !ok || s.Value != c.want {
			t.Errorf("%s %v = %v (found %v), want %v", c.name, c.labels, s.Value, ok, c.want)
		}
	}
	// gateways without monitoring report "~": no latency, no warning
	if _, ok := sampleBy(res, "opnsense_gateway_delay_ms", "gateway", "WAN_DHCP6"); ok {
		t.Error("an unmonitored gateway must not get a latency")
	}
	// an enabled OpenVPN server that does not run has no status; it shows up as a stopped service instead
	if _, ok := sampleBy(res, "opnsense_openvpn_connected", "connection", "Partner access"); ok {
		t.Error("an OpenVPN instance without status must not get a value")
	}

	// a wrong secret: the device counts as down with a clear message
	res = Poll(context.Background(), d, Values{"url": srv.URL, "api_key": "monitor-key", "api_secret": "wrong", "skip_tls_verify": "true"})
	if res.Up || !strings.Contains(res.Requests[0].Error, "login refused") {
		t.Fatalf("wrong secret: %+v", res.Requests)
	}
}

// pfSense 2.7 over SNMP: bsnmpd with the modules MibII, PF (BEGEMOT-PF-MIB) and Host Resources.
func TestPfSensePackage(t *testing.T) {
	str := func(oid, s string) gosnmp.SnmpPDU {
		return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.OctetString, Value: []byte(s)}
	}
	num := func(oid string, v int) gosnmp.SnmpPDU {
		return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Integer, Value: v}
	}
	gauge := func(oid string, v uint) gosnmp.SnmpPDU {
		return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Gauge32, Value: v}
	}
	c32 := func(oid string, v uint) gosnmp.SnmpPDU {
		return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Counter32, Value: v}
	}
	c64 := func(oid string, v uint64) gosnmp.SnmpPDU {
		return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Counter64, Value: v}
	}
	pf, st, ifx, ift := "1.3.6.1.4.1.12325.1.200.1.", "1.3.6.1.2.1.25.2.3.1.", "1.3.6.1.2.1.31.1.1.1.", "1.3.6.1.2.1.2.2.1."
	agent := startAgent(t, "public",
		str("1.3.6.1.2.1.1.1.0", "pfSense fw02.example.local 2.7.2-RELEASE pfSense FreeBSD 14.0-CURRENT amd64"),
		str("1.3.6.1.2.1.1.5.0", "fw02.example.local"),
		num(pf+"1.1.0", 1), gauge(pf+"3.1.0", 48211), gauge(pf+"5.1.0", 400000),
		gosnmp.SnmpPDU{Name: "1.3.6.1.2.1.25.1.1.0", Type: gosnmp.TimeTicks, Value: uint32(123456700)},
		num("1.3.6.1.2.1.25.3.3.1.2.1", 12), num("1.3.6.1.2.1.25.3.3.1.2.2", 18),
		// hrStorageTable: memory and two file systems
		str(st+"3.1", "Real Memory Metrics"), str(st+"3.31", "/, type: zfs, dev: pfSense/ROOT/default"), str(st+"3.32", "/var/log, type: zfs, dev: pfSense/var/log"),
		num(st+"5.1", 2000000), num(st+"5.31", 25000000), num(st+"5.32", 24000000),
		num(st+"6.1", 1500000), num(st+"6.31", 22500000), num(st+"6.32", 100000),
		// interfaces igc0 (WAN, up) and igc1 (LAN, down)
		str(ifx+"1.1", "igc0"), str(ifx+"1.2", "igc1"),
		str(ifx+"18.1", "WAN"), str(ifx+"18.2", "LAN"),
		c64(ifx+"6.1", 987654321), c64(ifx+"6.2", 5),
		c64(ifx+"10.1", 123456789), c64(ifx+"10.2", 5),
		num(ift+"8.1", 1), num(ift+"8.2", 2),
		c32(ift+"14.1", 3), c32(ift+"14.2", 0),
		c32(ift+"20.1", 0), c32(ift+"20.2", 0),
	)
	res := Poll(context.Background(), loadPackage(t, "pfsense.yaml"), Values{"address": agent.addr(), "snmp_version": "2c"})
	if !res.Up {
		t.Fatalf("down: %+v", res.Requests)
	}
	for _, r := range res.Requests {
		if r.Error != "" || r.Warning != "" {
			t.Errorf("request %s: %s %s", r.ID, r.Error, r.Warning)
		}
	}
	checks := []struct {
		name   string
		labels []string
		want   float64
	}{
		{"pfsense_info", []string{"hostname", "fw02.example.local", "description", "pfSense fw02.example.local 2.7.2-RELEASE pfSense FreeBSD 14.0-CURRENT amd64"}, 1},
		{"pfsense_pf_running", nil, 1},
		{"pfsense_pf_states", nil, 48211},
		{"pfsense_pf_states_limit", nil, 400000},
		{"pfsense_uptime_seconds", nil, 1234567},
		{"pfsense_cpu_load_percent", []string{"cpu", "2"}, 18},
		{"pfsense_storage_size_units", []string{"storage", "/, type: zfs, dev: pfSense/ROOT/default"}, 25000000},
		{"pfsense_storage_used_units", []string{"storage", "/, type: zfs, dev: pfSense/ROOT/default"}, 22500000},
		{"pfsense_interface_receive_bytes_total", []string{"interface", "igc0", "description", "WAN"}, 987654321},
		{"pfsense_interface_receive_errors_total", []string{"interface", "igc0"}, 3},
		{"pfsense_interface_link_up", []string{"interface", "igc0"}, 1},
		{"pfsense_interface_link_up", []string{"interface", "igc1", "description", "LAN"}, 0},
	}
	for _, c := range checks {
		if s, ok := sampleBy(res, c.name, c.labels...); !ok || s.Value != c.want {
			t.Errorf("%s %v = %v (found %v), want %v", c.name, c.labels, s.Value, ok, c.want)
		}
	}
}
