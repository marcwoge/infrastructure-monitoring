// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// redfishServer serves a DMTF Redfish mockup (testdata/redfish/<mockup>, from the DMTF
// Redfish-Publications repository, BSD-3-Clause) with HTTP Basic authentication. patch may
// change a document before it is sent; hits counts the requests per path.
func redfishServer(t *testing.T, mockup string, patch map[string]func(string) string) (*httptest.Server, map[string]int) {
	t.Helper()
	var mu sync.Mutex
	hits := map[string]int{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "monitor" || p != "s3cret-ro" {
			w.Header().Set("WWW-Authenticate", `Basic realm="Redfish"`)
			http.Error(w, `{"error":{"code":"Base.1.8.GeneralError"}}`, http.StatusUnauthorized)
			return
		}
		mu.Lock()
		hits[r.URL.Path]++
		mu.Unlock()
		rel := strings.TrimPrefix(strings.TrimSuffix(r.URL.Path, "/"), "/redfish/v1")
		data, err := os.ReadFile(filepath.Join("testdata", "redfish", mockup, filepath.FromSlash(rel), "index.json"))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		body := string(data)
		if f := patch[r.URL.Path]; f != nil {
			body = f(body)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv, hits
}

func redfishValues(srv *httptest.Server) Values {
	return Values{"url": srv.URL, "username": "monitor", "password": "s3cret-ro", "skip_tls_verify": "true"}
}

type sampleCheck struct {
	name   string
	labels []string
	want   float64
}

func checkSamples(t *testing.T, res Result, checks []sampleCheck) {
	t.Helper()
	for _, c := range checks {
		if s, ok := sampleBy(res, c.name, c.labels...); !ok || s.Value != c.want {
			t.Errorf("%s %v = %v (found %v), want %v", c.name, c.labels, s.Value, ok, c.want)
		}
	}
}

func requireClean(t *testing.T, res Result) {
	t.Helper()
	if !res.Up {
		t.Fatalf("down: %+v", res.Requests)
	}
	for _, r := range res.Requests {
		if r.Error != "" || r.Warning != "" {
			t.Errorf("request %s: error %q warning %q", r.ID, r.Error, r.Warning)
		}
	}
}

// public-tower: one system with four storage subsystems, two power supplies (one with a
// warning) in a redundancy group, temperatures and fans with thresholds.
func TestRedfishPackageTower(t *testing.T) {
	srv, hits := redfishServer(t, "public-tower", nil)
	d := loadPackage(t, "redfish-bmc.yaml")
	res := Poll(context.Background(), d, redfishValues(srv))
	requireClean(t, res)
	checkSamples(t, res, []sampleCheck{
		{"redfish_system_info", []string{"system", "437XR1238R2", "manufacturer", "Contoso", "model", "3500", "serial", "437XR1238R2", "bios", "P79 v1.95 (12/06/2019)", "hostname", "devrender2"}, 1},
		{"redfish_system_health", []string{"system", "437XR1238R2"}, 0},
		{"redfish_system_health_rollup", []string{"system", "437XR1238R2"}, 0},
		{"redfish_system_power_on", []string{"system", "437XR1238R2", "state", "On"}, 1},
		{"redfish_memory_health", []string{"system", "437XR1238R2"}, 0},
		{"redfish_processor_health", []string{"system", "437XR1238R2"}, 0},
		{"redfish_manager_info", []string{"manager", "BMC", "type", "BMC", "firmware", "1.45.455b66-rev4"}, 1},
		{"redfish_manager_health", []string{"manager", "BMC"}, 0},
		{"redfish_psu_health", []string{"chassis", "Tower", "member", "0", "psu", "Power Supply Bay 1", "state", "Enabled"}, 1},
		{"redfish_psu_health", []string{"chassis", "Tower", "member", "1", "psu", "Power Supply Bay 2"}, 0},
		{"redfish_psu_capacity_watts", []string{"psu", "Power Supply Bay 1"}, 1100},
		{"redfish_psu_output_watts", []string{"psu", "Power Supply Bay 2"}, 463},
		{"redfish_power_redundancy_health", []string{"chassis", "Tower", "group", "PowerSupply Redundancy Group 1", "mode", "N+m"}, 0},
		{"redfish_power_consumed_watts", []string{"chassis", "Tower", "member", "0"}, 926},
		{"redfish_temperature_celsius", []string{"chassis", "Tower", "sensor", "CPU1 Temp", "context", "CPU"}, 41},
		{"redfish_temperature_upper_warning_celsius", []string{"sensor", "CPU1 Temp"}, 42},
		{"redfish_temperature_upper_critical_celsius", []string{"sensor", "Chassis Intake Temp"}, 40},
		{"redfish_temperature_upper_fatal_celsius", []string{"sensor", "Chassis Intake Temp"}, 50},
		{"redfish_temperature_health", []string{"sensor", "CPU1 Temp"}, 0},
		{"redfish_fan_reading", []string{"chassis", "Tower", "fan", "BaseBoard System Fan", "unit", "RPM"}, 2100},
		{"redfish_fan_health", []string{"fan", "BaseBoard System Fan Backup", "state", "Enabled"}, 0},
		{"redfish_fan_redundancy_health", []string{"group", "BaseBoard System Fans"}, 0},
		{"redfish_storage_health", []string{"storage", "RAIDIntegrated"}, 0},
		{"redfish_storage_health_rollup", []string{"storage", "NVMeSWRAID"}, 0},
		{"redfish_storage_controller_health", []string{"controller", "Contoso HW RAID"}, 0},
		{"redfish_storage_controller_info", []string{"controller", "Contoso HW RAID", "firmware", "23.13.06.0006"}, 1},
		{"redfish_drive_health", []string{"storage", "RAIDIntegrated", "id", "Disk-1-0", "drive", "Disk 1-0", "state", "Enabled"}, 0},
		{"redfish_drive_health", []string{"id", "Disk-1-4", "state", "Absent"}, 0},
		{"redfish_drive_health", []string{"storage", "NVMeSWRAID", "id", "M.2-1"}, 0},
		{"redfish_drive_info", []string{"id", "Disk-2-0", "media", "SSD", "protocol", "NVMe"}, 1},
		{"redfish_volume_health", []string{"storage", "NVMeSWRAID", "id", "Boot", "raid", "RAID1"}, 0},
		{"redfish_volume_health", []string{"storage", "RAIDIntegrated", "id", "Secondary", "raid", "RAID5"}, 0},
		{"redfish_volume_capacity_bytes", []string{"id", "Boot"}, 1125899906842624},
	})
	// the disabled CPU2 sensor has no reading (and no health) – no sample, no warning
	if _, ok := sampleBy(res, "redfish_temperature_celsius", "sensor", "CPU2 Temp"); ok {
		t.Error("a disabled sensor must not report a temperature")
	}
	// 4 storage subsystems, 18 drive bays, 5 volumes reachable (the mockup's HAFiberChannel links
	// to the NVMeSecondary volumes, which are read once)
	if n := countSamples(res, "redfish_storage_health"); n != 4 {
		t.Errorf("storage subsystems: %d", n)
	}
	if n := countSamples(res, "redfish_drive_health"); n != 18 {
		t.Errorf("drives: %d", n)
	}
	if n := countSamples(res, "redfish_volume_health"); n != 5 {
		t.Errorf("volumes: %d", n)
	}
	// documents several requests walk through are fetched once per poll
	for _, p := range []string{"/redfish/v1/Systems", "/redfish/v1/Systems/437XR1238R2", "/redfish/v1/Systems/437XR1238R2/Storage",
		"/redfish/v1/Systems/437XR1238R2/Storage/RAIDIntegrated", "/redfish/v1/Chassis", "/redfish/v1/Chassis/Tower"} {
		if hits[p] != 1 {
			t.Errorf("%s fetched %d times", p, hits[p])
		}
	}

	// a wrong password: the BMC counts as down with a clear message
	v := redfishValues(srv)
	v["password"] = "wrong"
	res = Poll(context.Background(), d, v)
	if res.Up || !strings.Contains(res.Requests[0].Error, "login refused") {
		t.Fatalf("wrong password: %+v", res.Requests)
	}
}

// public-localstorage: other resource names (Chassis/1U, volumes 1–3, drives below the chassis),
// a single power supply with a warning and no redundancy group.
func TestRedfishPackageLocalStorage(t *testing.T) {
	srv, _ := redfishServer(t, "public-localstorage", nil)
	d := loadPackage(t, "redfish-bmc.yaml")
	res := Poll(context.Background(), d, redfishValues(srv))
	requireClean(t, res)
	checkSamples(t, res, []sampleCheck{
		{"redfish_system_info", []string{"system", "437XR1138R2", "bios", "P79 v1.33 (02/28/2015)"}, 1},
		{"redfish_manager_info", []string{"manager", "BMC", "firmware", "1.00"}, 1},
		{"redfish_psu_health", []string{"chassis", "1U", "member", "0", "psu", "Power Supply Bay"}, 1},
		{"redfish_temperature_celsius", []string{"chassis", "1U", "sensor", "Chassis Intake Temp"}, 25},
		{"redfish_drive_health", []string{"storage", "1", "id", "3F5A8C54207B7233", "drive", "Drive Sample"}, 0},
		{"redfish_drive_failure_predicted", []string{"id", "32ADF365C6C1B7BD"}, 0},
		{"redfish_volume_health", []string{"storage", "1", "id", "1", "volume", "Virtual Disk 1", "raid", "RAID1"}, 0},
		{"redfish_volume_health", []string{"storage", "1", "id", "3", "raid", "RAID0"}, 0},
	})
	if n := countSamples(res, "redfish_drive_health"); n != 4 {
		t.Errorf("drives: %d", n)
	}
	if n := countSamples(res, "redfish_power_redundancy_health"); n != 0 {
		t.Errorf("redundancy groups: %d", n)
	}
}

// Failures as BMCs report them: a failed power supply, lost redundancy, a failed fan, a hot
// sensor, a failed and a predicted-to-fail drive and a degraded volume.
func TestRedfishPackageFailures(t *testing.T) {
	srv, _ := redfishServer(t, "public-tower", redfishFailures())
	d := loadPackage(t, "redfish-bmc.yaml")
	res := Poll(context.Background(), d, redfishValues(srv))
	if !res.Up {
		t.Fatalf("down: %+v", res.Requests)
	}
	checkSamples(t, res, []sampleCheck{
		{"redfish_psu_health", []string{"psu", "Power Supply Bay 2", "state", "UnavailableOffline"}, 2},
		{"redfish_power_redundancy_health", []string{"group", "PowerSupply Redundancy Group 1", "state", "Enabled"}, 2},
		{"redfish_fan_reading", []string{"fan", "BaseBoard System Fan Backup", "state", "Enabled"}, 0},
		{"redfish_fan_lower_critical", []string{"fan", "BaseBoard System Fan Backup", "state", "Enabled"}, 500},
		{"redfish_temperature_celsius", []string{"sensor", "Chassis Intake Temp"}, 44},
		{"redfish_drive_health", []string{"id", "Disk-1-2"}, 2},
		{"redfish_drive_failure_predicted", []string{"id", "Disk-2-1"}, 1},
		{"redfish_volume_health", []string{"id", "Secondary"}, 1},
	})
}

// replaceAfter replaces the first old after marker (the next field of that member).
func replaceAfter(s, marker, old, new string) string {
	k := strings.Index(s, marker)
	if k < 0 {
		return s
	}
	return s[:k] + strings.Replace(s[k:], old, new, 1)
}

// replaceLast replaces the last old (the redundancy group comes last in Power and Thermal).
func replaceLast(s, old, new string) string {
	i := strings.LastIndex(s, old)
	if i < 0 {
		return s
	}
	return s[:i] + new + s[i+len(old):]
}

// redfishFailures: a failed power supply, lost redundancy, a stopped fan, a hot sensor, a failed
// and a predicted-to-fail drive and a degraded volume.
func redfishFailures() map[string]func(string) string {
	health := func(old, new string) func(string) string {
		return func(s string) string { return strings.Replace(s, old, new, 1) }
	}
	return map[string]func(string) string{
		"/redfish/v1/Chassis/Tower/Power": func(s string) string {
			// bay 2: no input power; the redundancy group is lost
			k := strings.Index(s, `"Power Supply Bay 2"`)
			bay := strings.Replace(strings.Replace(s[k:], `"Enabled"`, `"UnavailableOffline"`, 1), `"Health": "OK"`, `"Health": "Critical"`, 1)
			s = s[:k] + bay
			i := strings.LastIndex(s, `"Health": "OK"`) // the redundancy group comes last
			return s[:i] + `"Health": "Critical"` + s[i+len(`"Health": "OK"`):]
		},
		"/redfish/v1/Chassis/Tower/Thermal": func(s string) string {
			s = strings.Replace(s, `"ReadingCelsius": 25,`, `"ReadingCelsius": 44,`, 1)
			return strings.Replace(s, `"Reading": 2050,`, `"Reading": 0, "LowerThresholdCritical": 500,`, 1)
		},
		"/redfish/v1/Chassis/Tower/Drives/Disk-1-2":                                health(`"Health": "OK"`, `"Health": "Critical"`),
		"/redfish/v1/Chassis/Tower/Drives/Disk-2-1":                                health(`"Status": {`, `"FailurePredicted": true, "Status": {`),
		"/redfish/v1/Systems/437XR1238R2/Storage/RAIDIntegrated/Volumes/Secondary": health(`"Health": "OK"`, `"Health": "Warning"`),
	}
}

// redfishQuirks: states that must not raise alarms by themselves – an empty fan bay that reads 0
// below its threshold, a fan redundancy group that is switched off and a power redundancy group
// that is not redundant by design (both Warning) – plus two critical sensors the alert must see:
// CPU1 with Health Critical below its threshold, the intake below its lower critical threshold.
func redfishQuirks() map[string]func(string) string {
	return map[string]func(string) string{
		"/redfish/v1/Chassis/Tower/Power": func(s string) string {
			s = replaceLast(s, `"State": "Enabled"`, `"State": "UnavailableOffline"`)
			return replaceLast(s, `"Health": "OK"`, `"Health": "Warning"`)
		},
		"/redfish/v1/Chassis/Tower/Thermal": func(s string) string {
			s = replaceAfter(s, `"BaseBoard System Fan Backup"`, `"State": "Enabled"`, `"State": "Absent"`)
			s = strings.Replace(s, `"Reading": 2050,`, `"Reading": 0, "LowerThresholdCritical": 500,`, 1)
			s = replaceLast(s, `"State": "Enabled"`, `"State": "Disabled"`)
			s = replaceLast(s, `"Health": "OK"`, `"Health": "Warning"`)
			s = replaceAfter(s, `"CPU1 Temp"`, `"Health": "OK"`, `"Health": "Critical"`)
			return strings.Replace(s, `"ReadingCelsius": 25,`, `"ReadingCelsius": 3,`, 1)
		},
	}
}

// redfishPoweredOff: the server is off and its fans stand still below their threshold.
func redfishPoweredOff() map[string]func(string) string {
	return map[string]func(string) string{
		"/redfish/v1/Systems/437XR1238R2": func(s string) string {
			return strings.Replace(s, `"PowerState": "On"`, `"PowerState": "Off"`, 1)
		},
		"/redfish/v1/Chassis/Tower/Thermal": func(s string) string {
			s = strings.Replace(s, `"Reading": 2100,`, `"Reading": 0, "LowerThresholdCritical": 500,`, 1)
			return strings.Replace(s, `"Reading": 2050,`, `"Reading": 0, "LowerThresholdCritical": 500,`, 1)
		},
	}
}

func TestRedfishPackageQuirks(t *testing.T) {
	srv, _ := redfishServer(t, "public-tower", redfishQuirks())
	d := loadPackage(t, "redfish-bmc.yaml")
	res := Poll(context.Background(), d, redfishValues(srv))
	requireClean(t, res)
	checkSamples(t, res, []sampleCheck{
		{"redfish_fan_reading", []string{"fan", "BaseBoard System Fan Backup", "state", "Absent"}, 0},
		{"redfish_fan_lower_critical", []string{"fan", "BaseBoard System Fan Backup", "state", "Absent"}, 500},
		{"redfish_fan_redundancy_health", []string{"group", "BaseBoard System Fans", "state", "Disabled"}, 1},
		{"redfish_power_redundancy_health", []string{"group", "PowerSupply Redundancy Group 1", "state", "UnavailableOffline"}, 1},
		{"redfish_temperature_health", []string{"sensor", "CPU1 Temp", "state", "Enabled"}, 2},
		{"redfish_temperature_celsius", []string{"sensor", "CPU1 Temp"}, 41},
		{"redfish_temperature_celsius", []string{"sensor", "Chassis Intake Temp"}, 3},
		{"redfish_temperature_lower_critical_celsius", []string{"sensor", "Chassis Intake Temp"}, 5},
	})

	srv, _ = redfishServer(t, "public-tower", redfishPoweredOff())
	res = Poll(context.Background(), d, redfishValues(srv))
	requireClean(t, res)
	checkSamples(t, res, []sampleCheck{
		{"redfish_system_power_on", []string{"state", "Off"}, 0},
		{"redfish_fan_reading", []string{"fan", "BaseBoard System Fan", "state", "Enabled"}, 0},
	})
}

// Links that leave the instance are not followed; nothing reaches another host.
func TestFollowStaysOnInstance(t *testing.T) {
	var other int
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { other++ }))
	defer evil.Close()
	eu, _ := url.Parse(evil.URL)
	srv, _ := redfishServer(t, "public-tower", map[string]func(string) string{
		"/redfish/v1/Systems": func(s string) string {
			return strings.Replace(s, `"Members": [`, `"Members": [{"@odata.id": "`+evil.URL+`/redfish/v1/Systems/x"}, {"@odata.id": "//`+eu.Host+`/x"}, {"@odata.id": "relative/x"}, {"@odata.id": "/\\`+eu.Host+`/x"},`, 1)
		},
	})
	d := loadPackage(t, "redfish-bmc.yaml")
	res := Poll(context.Background(), d, redfishValues(srv))
	if other != 0 {
		t.Fatalf("%d requests reached another host", other)
	}
	if _, ok := sampleBy(res, "redfish_system_info", "system", "437XR1238R2"); !ok {
		t.Error("the system on the instance is still read")
	}
	var warned bool
	for _, r := range res.Requests {
		warned = warned || r.ID == "systems" && strings.Contains(r.Warning, "is not a path on the instance")
	}
	if !warned {
		t.Errorf("no warning about the foreign links: %+v", res.Requests)
	}
}

func TestInstanceLink(t *testing.T) {
	base, _ := url.Parse("https://bmc.example.local:8443/redfish/v1/Systems")
	for link, want := range map[string]string{
		"/redfish/v1/Systems/1":                         "https://bmc.example.local:8443/redfish/v1/Systems/1",
		"/redfish/v1/Chassis/1U/Power#/PowerSupplies/0": "https://bmc.example.local:8443/redfish/v1/Chassis/1U/Power",
		"/redfish/v1/Systems/System.Embedded.1":         "https://bmc.example.local:8443/redfish/v1/Systems/System.Embedded.1",
		"https://other.example/redfish/v1":              "",
		"//other.example/redfish/v1":                    "",
		`/\other.example/x`:                             "",
		"Systems/1":                                     "",
		"":                                              "",
		"javascript:alert(1)":                           "",
	} {
		u, err := instanceLink(base, link)
		got := ""
		if err == nil {
			got = u.String()
		}
		if got != want {
			t.Errorf("%q → %q (%v), want %q", link, got, err, want)
		}
	}
}

func TestFollowValidation(t *testing.T) {
	for _, tc := range []struct{ extra, want string }{
		{"        format: xml\n        follow: [Members]\n", "follow: only with format json"},
		{"        format: json\n        follow: [a, b, c, d, e, f, g]\n", "at most 6 steps"},
		{"        format: json\n        follow: [\" \"]\n", "follow[0]"},
	} {
		raw := strings.Replace(manifestWith("{{url}}/redfish/v1/Systems", ""), "        format: json\n", tc.extra, 1)
		if _, err := Parse([]byte(raw)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: %v", tc.extra, err)
		}
	}
}

func countSamples(res Result, name string) int {
	n := 0
	for _, s := range res.Samples {
		if s.Name == name {
			n++
		}
	}
	return n
}
