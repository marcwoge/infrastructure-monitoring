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
)

// UniFi Network API (Integration API) of a UniFi OS console, responses shaped after the OpenAPI
// specification of Network 11.0.97 on developer.ui.com. The site health (stat/health) belongs to the
// classic controller API, which Ubiquiti does not document; its shape follows common client libraries.
func TestUniFiNetworkPackage(t *testing.T) {
	const (
		key     = "unifi-test-key"
		siteID  = "88f7af54-98f8-306a-a1c7-c9349722b1f6"
		gateway = "6a1d2c3b-4e5f-4a6b-8c7d-0e1f2a3b4c5d"
		base    = "/proxy/network/integration/v1"
	)
	files := map[string]string{
		base + "/info":                         "info.json",
		base + "/sites":                        "sites.json",
		base + "/sites/" + siteID + "/devices": "devices.json",
		base + "/pending-devices":              "pending_devices.json",
		base + "/sites/" + siteID + "/devices/" + gateway + "/statistics/latest": "statistics_latest.json",
		"/proxy/network/api/s/default/stat/health":                               "stat_health.json",
	}
	clients := map[string]string{"": "clients.json", "type.eq('WIRED')": "clients_wired.json", "type.eq('WIRELESS')": "clients_wireless.json"}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-KEY") != key {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"statusCode":401,"statusName":"UNAUTHORIZED","code":"api.authentication.missing-credentials","message":"Missing credentials"}`))
			return
		}
		f, ok := files[r.URL.Path]
		if r.URL.Path == base+"/sites/"+siteID+"/clients" {
			f, ok = clients[r.URL.Query().Get("filter")]
		}
		if !ok || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		// list endpoints return 25 entries unless asked for more
		if list := !strings.HasSuffix(r.URL.Path, "/info") && !strings.HasSuffix(r.URL.Path, "/latest"); list && strings.HasPrefix(r.URL.Path, base) && r.URL.Query().Get("limit") == "" {
			t.Errorf("%s without limit", r.URL.Path)
		}
		data, err := os.ReadFile("testdata/unifi-network/" + f)
		if err != nil {
			t.Error(err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(data)
	}))
	defer srv.Close()
	d := loadPackage(t, "unifi-network.yaml")
	values := Values{"url": srv.URL + "/proxy/network", "api_key": key, "site_id": siteID, "site_name": "default",
		"gateway_id": gateway, "skip_tls_verify": "true"}

	res := Poll(context.Background(), d, values)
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
		{"unifi_info", []string{"version", "9.1.0"}, 1},
		{"unifi_sites", nil, 2},
		{"unifi_site_info", []string{"site_id", "550e8400-e29b-41d4-a716-446655440000", "reference", "x4kq2m7p", "site_name", "Branch office"}, 1},
		{"unifi_devices", nil, 6},
		{"unifi_device_info", []string{"device", "IW HD", "model", "UHDIW", "mac", "94:2a:6f:26:c6:ca", "ip", "192.168.1.55", "firmware", "6.6.55", "state", "ONLINE"}, 1},
		{"unifi_device_online", []string{"device", "Gateway"}, 1},
		{"unifi_device_online", []string{"device", "AP Warehouse"}, 0},
		{"unifi_device_offline", []string{"device", "AP Warehouse", "mac", "94:2a:6f:00:00:04"}, 1},
		{"unifi_device_offline", []string{"device", "AP Hall"}, 0},
		{"unifi_device_disconnected", []string{"device", "AP Hall"}, 1},
		{"unifi_device_disconnected", []string{"device", "AP Warehouse"}, 0},
		{"unifi_device_transitional", []string{"device", "AP Reception"}, 1},
		{"unifi_device_transitional", []string{"device", "Core switch"}, 0},
		{"unifi_device_firmware_updatable", []string{"device", "Core switch", "firmware", "7.1.26"}, 1},
		{"unifi_device_firmware_updatable", []string{"device", "Gateway"}, 0},
		{"unifi_clients", nil, 42},
		{"unifi_clients_wired", nil, 14},
		{"unifi_clients_wireless", nil, 25},
		{"unifi_pending_devices", nil, 1},
		{"unifi_gateway_uptime_seconds", nil, 1209600},
		{"unifi_gateway_cpu_percent", nil, 12.5},
		{"unifi_gateway_memory_percent", nil, 61.3},
		{"unifi_gateway_uplink_receive_bps", nil, 38500000},
		{"unifi_gateway_uplink_transmit_bps", nil, 4200000},
		{"unifi_subsystem_status", []string{"subsystem", "wan"}, 1},
		{"unifi_subsystem_status", []string{"subsystem", "www"}, 1},
		{"unifi_subsystem_status", []string{"subsystem", "wlan"}, 2},
		{"unifi_subsystem_status", []string{"subsystem", "vpn"}, 0},
		{"unifi_wan_isp_info", []string{"isp", "Example Telecom"}, 1},
		{"unifi_wan_ip_info", []string{"wan_ip", "203.0.113.10"}, 1},
		{"unifi_internet_latency_ms", nil, 11},
	}
	for _, c := range checks {
		if s, ok := sampleBy(res, c.name, c.labels...); !ok || s.Value != c.want {
			t.Errorf("%s %v = %v (found %v), want %v", c.name, c.labels, s.Value, ok, c.want)
		}
	}
	// "latency_average" of the WAN monitors must not be read as the internet latency
	n := 0
	for _, s := range res.Samples {
		if s.Name == "unifi_internet_latency_ms" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d latency samples, want 1", n)
	}

	// without gateway ID only the gateway request fails; the console stays up
	values["gateway_id"] = ""
	res = Poll(context.Background(), d, values)
	if !res.Up {
		t.Fatalf("without gateway: %+v", res.Requests)
	}
	for _, r := range res.Requests {
		if (r.Error != "") != (r.ID == "gateway") {
			t.Errorf("without gateway, request %s: %q", r.ID, r.Error)
		}
	}

	// a wrong key: the device counts as down with a clear message
	values["api_key"] = "wrong"
	res = Poll(context.Background(), d, values)
	if res.Up || !strings.Contains(res.Requests[0].Error, "login refused") {
		t.Fatalf("wrong key: %+v", res.Requests)
	}
}
