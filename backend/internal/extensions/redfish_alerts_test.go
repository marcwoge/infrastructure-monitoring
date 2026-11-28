// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestRedfishAlertsVictoriaMetrics evaluates the alert rules of the Redfish package on the
// samples of the test scenarios in a VictoriaMetrics instance, when IRONWATCH_TEST_VM names one
// (e.g. http://localhost:8428 of "docker run -p 8428:8428 victoriametrics/victoria-metrics").
// Each scenario writes its samples under a host of its own.
func TestRedfishAlertsVictoriaMetrics(t *testing.T) {
	vm := os.Getenv("IRONWATCH_TEST_VM")
	if vm == "" {
		t.Skip("IRONWATCH_TEST_VM not set")
	}
	d := loadPackage(t, "redfish-bmc.yaml")
	run := strconv.FormatInt(time.Now().UnixNano(), 36)
	for _, sc := range []struct {
		name  string
		patch map[string]func(string) string
		want  []string // alert/subject that fire
	}{
		{"clean", nil, []string{"psu_warning/Power Supply Bay 1"}},
		{"failures", redfishFailures(), []string{
			"psu_failed/Power Supply Bay 2", "psu_warning/Power Supply Bay 1", "psu_redundancy_lost/PowerSupply Redundancy Group 1",
			"fan_failed/BaseBoard System Fan Backup", "temperature_critical/Chassis Intake Temp", "temperature_warning/Chassis Intake Temp",
			"drive_failed/Disk 1-2", "drive_degraded/Disk 2-1", "volume_degraded/Scratchpad Volume",
		}},
		{"quirks", redfishQuirks(), []string{
			"psu_warning/Power Supply Bay 1",
			"temperature_critical/CPU1 Temp", "temperature_critical/Chassis Intake Temp",
		}},
		{"poweredoff", redfishPoweredOff(), []string{"psu_warning/Power Supply Bay 1"}},
	} {
		t.Run(sc.name, func(t *testing.T) {
			srv, _ := redfishServer(t, "public-tower", sc.patch)
			res := Poll(context.Background(), d, redfishValues(srv))
			if !res.Up {
				t.Fatalf("down: %+v", res.Requests)
			}
			host := "redfish-" + sc.name + "-" + run
			importSamples(t, vm, host, res.Samples)
			var got []string
			for _, a := range d.Alerts {
				for _, subject := range evalAlert(t, vm, host, a) {
					got = append(got, a.ID+"/"+subject)
				}
			}
			sort.Strings(got)
			want := append([]string(nil), sc.want...)
			sort.Strings(want)
			if strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Errorf("firing:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
			}
		})
	}
}

func importSamples(t *testing.T, vm, host string, samples []Sample) {
	t.Helper()
	var b strings.Builder
	esc := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)
	for _, s := range samples {
		labels := map[string]string{"tenant": "test", "site": "lab", "host": host}
		for k, v := range s.Labels {
			labels[k] = v
		}
		var parts []string
		for k, v := range labels {
			parts = append(parts, k+`="`+esc.Replace(v)+`"`)
		}
		fmt.Fprintf(&b, "%s{%s} %g\n", s.Name, strings.Join(parts, ","), s.Value)
	}
	resp, err := http.Post(vm+"/api/v1/import/prometheus", "text/plain", strings.NewReader(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if r, err := http.Get(vm + "/internal/force_flush"); err == nil {
		r.Body.Close()
	}
	time.Sleep(2 * time.Second) // the search cache of VictoriaMetrics
}

// evalAlert returns the subjects for which the alert's condition holds on host.
func evalAlert(t *testing.T, vm, host string, a Alert) []string {
	t.Helper()
	q := url.Values{"query": {a.Query}, "nocache": {"1"}}
	resp, err := http.Get(vm + "/api/v1/query?" + q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out struct {
		Status string
		Error  string
		Data   struct {
			Result []struct {
				Metric map[string]string
				Value  []any
			}
		}
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || out.Status != "success" {
		t.Fatalf("%s: %v %s", a.ID, err, out.Error)
	}
	var subjects []string
	for _, r := range out.Data.Result {
		if r.Metric["host"] != host || len(r.Value) < 2 {
			continue
		}
		v, _ := strconv.ParseFloat(fmt.Sprint(r.Value[1]), 64)
		if a.Condition == "above" && v > a.Threshold || a.Condition == "below" && v < a.Threshold {
			subjects = append(subjects, r.Metric[a.Subject])
		}
	}
	return subjects
}
