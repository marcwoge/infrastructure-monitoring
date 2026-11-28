// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/gosnmp/gosnmp"
)

func loadPackage(t *testing.T, file string) *Device {
	t.Helper()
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

// Synology DSM 7 over SNMP: SYNOLOGY-SYSTEM/DISK/RAID-MIB, HOST-RESOURCES, UCD and IF-MIB.
func TestSynologyPackage(t *testing.T) {
	str := func(oid, s string) gosnmp.SnmpPDU {
		return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.OctetString, Value: []byte(s)}
	}
	num := func(oid string, v int) gosnmp.SnmpPDU {
		return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Integer, Value: v}
	}
	c64 := func(oid string, v uint64) gosnmp.SnmpPDU {
		return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Counter64, Value: v}
	}
	sys, disk, raid := "1.3.6.1.4.1.6574.1.", "1.3.6.1.4.1.6574.2.1.1.", "1.3.6.1.4.1.6574.3.1.1."
	agent := startAgent(t, "public",
		num(sys+"1.0", 1), num(sys+"2.0", 41), num(sys+"3.0", 1), num(sys+"4.1.0", 1), num(sys+"4.2.0", 2),
		str(sys+"5.1.0", "DS920+"), str(sys+"5.2.0", "2040PCN123456"), str(sys+"5.3.0", "DSM 7.2.2-72806 Update 3"), num(sys+"5.4.0", 1),
		// disks: index 0 and 1
		str(disk+"2.0", "Drive 1"), str(disk+"2.1", "Drive 2"),
		str(disk+"3.0", "WD40EFRX-68N32N0"), str(disk+"3.1", "WD40EFRX-68N32N0"),
		str(disk+"4.0", "SATA"), str(disk+"4.1", "SATA"),
		num(disk+"5.0", 1), num(disk+"5.1", 5),
		num(disk+"6.0", 36), num(disk+"6.1", 58),
		num(disk+"9.0", 0), num(disk+"9.1", 112),
		num(disk+"11.0", -1), num(disk+"11.1", 7),
		num(disk+"13.0", 1), num(disk+"13.1", 4),
		// storage pool and volume
		str(raid+"2.0", "Storage Pool 1"), str(raid+"2.1", "Volume 1"),
		num(raid+"3.0", 1), num(raid+"3.1", 11),
		c64(raid+"4.0", 1000), c64(raid+"4.1", 1_000_000_000_000),
		c64(raid+"5.0", 10000), c64(raid+"5.1", 7_800_000_000_000),
		gosnmp.SnmpPDU{Name: "1.3.6.1.2.1.25.1.1.0", Type: gosnmp.TimeTicks, Value: uint32(360000)},
		num("1.3.6.1.4.1.2021.11.11.0", 93), num("1.3.6.1.4.1.2021.4.5.0", 4_000_000), num("1.3.6.1.4.1.2021.4.6.0", 1_000_000),
		num("1.3.6.1.4.1.2021.4.14.0", 100_000), num("1.3.6.1.4.1.2021.4.15.0", 2_000_000),
		str("1.3.6.1.2.1.31.1.1.1.1.1", "lo"), str("1.3.6.1.2.1.31.1.1.1.1.2", "eth0"),
		c64("1.3.6.1.2.1.31.1.1.1.6.1", 5), c64("1.3.6.1.2.1.31.1.1.1.6.2", 123456789),
		c64("1.3.6.1.2.1.31.1.1.1.10.1", 5), c64("1.3.6.1.2.1.31.1.1.1.10.2", 987654321),
	)
	res := Poll(context.Background(), loadPackage(t, "synology-dsm.yaml"), Values{"address": agent.addr(), "snmp_version": "2c"})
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
		{"synology_info", []string{"model", "DS920+", "dsm", "DSM 7.2.2-72806 Update 3"}, 1},
		{"synology_cpu_fan_status", nil, 2},
		{"synology_update_available", nil, 1},
		{"synology_disk_status", []string{"disk", "Drive 2", "type", "SATA"}, 5},
		{"synology_disk_health_status", []string{"disk", "Drive 2"}, 4},
		{"synology_disk_temperature_celsius", []string{"disk", "Drive 2"}, 58},
		{"synology_disk_bad_sectors", []string{"disk", "Drive 2"}, 112},
		{"synology_disk_remaining_life_percent", []string{"disk", "Drive 1"}, -1},
		{"synology_disk_remaining_life_percent", []string{"disk", "Drive 2"}, 7},
		{"synology_raid_status", []string{"name", "Volume 1"}, 11},
		{"synology_raid_size_bytes", []string{"name", "Volume 1"}, 7.8e12},
		{"synology_uptime_seconds", nil, 3600},
		{"synology_memory_total_bytes", nil, 4_096_000_000},
		{"synology_network_transmit_bytes_total", []string{"interface", "eth0"}, 987654321},
	}
	for _, c := range checks {
		if s, ok := sampleBy(res, c.name, c.labels...); !ok || s.Value != c.want {
			t.Errorf("%s %v = %v (found %v), want %v", c.name, c.labels, s.Value, ok, c.want)
		}
	}
}

// TrueNAS SCALE 25.04 REST API with recorded responses.
func TestTrueNASPackage(t *testing.T) {
	files := map[string]string{
		"GET /api/v2.0/system/info":             "system_info.json",
		"GET /api/v2.0/pool":                    "pool.json",
		"GET /api/v2.0/alert/list":              "alert_list.json",
		"GET /api/v2.0/disk":                    "disk.json",
		"POST /api/v2.0/disk/temperatures":      "disk_temperatures.json",
		"POST /api/v2.0/update/check_available": "update_check_available.json",
		"GET /api/v2.0/pool/snapshottask":       "snapshottask.json",
		"GET /api/v2.0/replication":             "replication.json",
		"GET /api/v2.0/cloudsync":               "cloudsync.json",
	}
	var bodies []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer 1-abcdef" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodPost {
			b, _ := io.ReadAll(r.Body)
			bodies = append(bodies, string(b))
		}
		f, ok := files[r.Method+" "+r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		data, err := os.ReadFile("testdata/truenas/" + f)
		if err != nil {
			t.Error(err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(data)
	}))
	defer srv.Close()
	d := loadPackage(t, "truenas.yaml")

	res := Poll(context.Background(), d, Values{"url": srv.URL, "api_key": "1-abcdef", "skip_tls_verify": "true"})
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
		{"truenas_info", []string{"version", "25.04.2.4", "model", "TrueNAS-MINI-3.0-X+", "hostname", "nas01"}, 1},
		{"truenas_uptime_seconds", nil, 1048447.12},
		{"truenas_load1", nil, 0.42},
		{"truenas_pool_online", []string{"pool", "tank", "status", "ONLINE"}, 1},
		{"truenas_pool_online", []string{"pool", "backup", "status", "DEGRADED"}, 0},
		{"truenas_pool_healthy", []string{"pool", "backup"}, 0},
		{"truenas_pool_allocated_bytes", []string{"pool", "tank"}, 9596674926182},
		{"truenas_alert", []string{"level", "CRITICAL", "klass", "VolumeStatus", "dismissed", "false"}, 1},
		{"truenas_alert", []string{"level", "INFO", "dismissed", "true"}, 1},
		{"truenas_disk_info", []string{"disk", "nvme0n1", "type", "SSD"}, 1},
		{"truenas_disk_temperature_celsius", []string{"disk", "sdb"}, 36},
		{"truenas_update_available", nil, 1},
		{"truenas_pool_scan_errors", []string{"pool", "tank", "function", "SCRUB"}, 2},
		{"truenas_pool_scan_running", []string{"pool", "tank"}, 0},
		{"truenas_pool_scan_end_timestamp_seconds", []string{"pool", "tank", "function", "SCRUB"}, 1763280000},
		{"truenas_snapshot_task_failed", []string{"task", "2", "dataset", "tank/vm"}, 1},
		{"truenas_snapshot_task_failed", []string{"task", "1", "dataset", "tank/data"}, 0},
		{"truenas_snapshot_task_enabled", []string{"task", "3"}, 0},
		{"truenas_replication_failed", []string{"task", "tank/vm - offsite", "direction", "PUSH"}, 1},
		{"truenas_replication_failed", []string{"task", "tank/data - offsite"}, 0},
		{"truenas_cloudsync_failed", []string{"task", "Photos to S3"}, 1},
		{"truenas_cloudsync_failed", []string{"task", "Documents to B2"}, 0},
		{"truenas_cloudsync_enabled", []string{"task", "New task"}, 0},
	}
	for _, c := range checks {
		if s, ok := sampleBy(res, c.name, c.labels...); !ok || s.Value != c.want {
			t.Errorf("%s %v = %v (found %v), want %v", c.name, c.labels, s.Value, ok, c.want)
		}
	}
	// the NVMe disk without a sensor (null) is skipped quietly, not counted as 0 °C
	if _, ok := sampleBy(res, "truenas_disk_temperature_celsius", "disk", "nvme0n1"); ok {
		t.Error("null temperature must not become a value")
	}
	// a pool that was never scrubbed (scan null) and a cloud sync task that never ran (job null) give no value
	if _, ok := sampleBy(res, "truenas_pool_scan_errors", "pool", "backup"); ok {
		t.Error("pool without scan must not get a scan value")
	}
	if _, ok := sampleBy(res, "truenas_cloudsync_failed", "task", "New task"); ok {
		t.Error("cloud sync task without a job must not get a state")
	}
	if strings.Join(bodies, "|") != `{"names": []}|{}` {
		t.Errorf("POST bodies %q", bodies)
	}

	// a wrong key: the device counts as down with a clear message
	res = Poll(context.Background(), d, Values{"url": srv.URL, "api_key": "wrong", "skip_tls_verify": "true"})
	if res.Up || !strings.Contains(res.Requests[0].Error, "login refused") {
		t.Fatalf("wrong key: %+v", res.Requests)
	}
}
