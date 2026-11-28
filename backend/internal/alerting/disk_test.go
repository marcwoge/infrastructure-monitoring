// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package alerting

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"ironwatch/internal/notify"
	"ironwatch/internal/store"
	"ironwatch/internal/upstream"
)

func TestDiskRules(t *testing.T) {
	l := func(subject string) map[string]string {
		m := map[string]string{"tenant": "acme", "site": "hq", "host": "nas1"}
		key := "device"
		if strings.HasPrefix(subject, "md") || subject == "tank" {
			key = "array"
		}
		m[key] = subject
		return m
	}
	src := &fakeSource{results: map[string][]upstream.Sample{
		diskSMARTQuery:       {{Labels: l("/dev/sda"), Value: 0}, {Labels: l("/dev/sdb"), Value: 1}},
		diskSectorsQuery:     {{Labels: l("/dev/sda"), Value: 0}, {Labels: l("/dev/sdb"), Value: 12}, {Labels: l("/dev/sdc"), Value: -3}},
		diskWearQuery:        {{Labels: l("/dev/nvme0"), Value: 93}, {Labels: l("/dev/nvme1"), Value: 12}},
		diskTemperatureQuery: {{Labels: l("/dev/nvme0"), Value: 71}, {Labels: l("/dev/sda"), Value: 32}},
		raidDegradedQuery:    {{Labels: l("md0"), Value: 0}, {Labels: l("md1"), Value: 1}},
		raidRebuildQuery:     {{Labels: l("md1"), Value: 1}, {Labels: l("tank"), Value: 0}},
	}}
	now := time.Now()
	run := func(kind string, threshold float64) []string {
		v, err := violations(context.Background(), src, store.Rule{Kind: kind, Threshold: threshold}, nil, now)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, x := range v {
			if x.Tenant != "acme" || x.Site != "hq" || x.Host != "nas1" {
				t.Errorf("%s: %+v", kind, x)
			}
			out = append(out, x.Subject)
		}
		return out
	}
	for kind, c := range map[string]struct {
		threshold float64
		want      string
	}{
		KindDiskSMART:       {0, "[/dev/sdb]"},
		KindDiskSectors:     {0, "[/dev/sdb]"}, // fewer pending sectors (rewritten) are no alert
		KindDiskWear:        {90, "[/dev/nvme0]"},
		KindDiskTemperature: {60, "[/dev/nvme0]"},
		KindRAIDDegraded:    {0, "[md1]"},
		KindRAIDRebuild:     {0, "[md1]"},
	} {
		if got := fmt.Sprint(run(kind, c.threshold)); got != c.want {
			t.Errorf("%s: %s, want %s", kind, got, c.want)
		}
	}
	for kind, unit := range map[string]string{KindDiskSMART: "", KindDiskSectors: "", KindRAIDDegraded: "", KindRAIDRebuild: "",
		KindDiskWear: "%", KindDiskTemperature: "°C"} {
		if Unit(kind) != unit {
			t.Errorf("unit of %s: %q", kind, Unit(kind))
		}
	}
	for _, c := range []struct {
		kind, subject, locale string
		value                 float64
		want                  string
	}{
		{KindDiskSMART, "/dev/sdb", "de", 1, "[KRITISCH] nas1: Festplatte /dev/sdb meldet SMART-Fehler"},
		{KindDiskSectors, "/dev/sdb", "en", 12, "[WARNING] nas1: disk /dev/sdb has new bad sectors"},
		{KindDiskWear, "/dev/nvme0", "de", 93, "[WARNUNG] nas1: SSD /dev/nvme0 ist zu 93 % abgenutzt"},
		{KindDiskTemperature, "/dev/nvme0", "en", 71, "[WARNING] nas1: disk /dev/nvme0 is at 71 °C"},
		{KindRAIDDegraded, "md1", "de", 1, "[KRITISCH] nas1: RAID/Pool md1 ist beeinträchtigt"},
		{KindRAIDRebuild, "md1", "en", 1, "[INFO] nas1: RAID/pool md1 is being rebuilt"},
	} {
		severity := map[string]string{KindDiskSMART: "critical", KindRAIDDegraded: "critical", KindRAIDRebuild: "info"}[c.kind]
		if severity == "" {
			severity = "warning"
		}
		m := Render(c.locale, store.Alert{RuleKind: c.kind, Severity: severity, Tenant: "acme", Host: "nas1", Subject: c.subject,
			Value: &c.value, StartedAt: now}, notify.StatusFiring, "Ironwatch", "", time.UTC, now)
		if !strings.HasPrefix(m.Title, c.want) {
			t.Errorf("%s: %s", c.kind, m.Title)
		}
	}
	// the temperature threshold is shown with its unit
	th, v := 60.0, 71.0
	m := Render("de", store.Alert{RuleKind: KindDiskTemperature, Severity: "warning", Host: "nas1", Subject: "/dev/nvme0", Value: &v,
		Threshold: &th, StartedAt: now}, notify.StatusFiring, "Ironwatch", "", time.UTC, now)
	if !strings.Contains(m.Body, "Aktueller Wert: 71 °C (Schwelle: 60 °C)") {
		t.Errorf("body: %s", m.Body)
	}
}

// TestDiskQueriesInVictoriaMetrics evaluates the queries in a real VictoriaMetrics (opt-in: IRONWATCH_TEST_VM_URL)
// with values as the disk health helper writes them, imported twice a few hours apart.
func TestDiskQueriesInVictoriaMetrics(t *testing.T) {
	base := strings.TrimRight(os.Getenv("IRONWATCH_TEST_VM_URL"), "/")
	if base == "" {
		t.Skip("IRONWATCH_TEST_VM_URL not set")
	}
	tenant := fmt.Sprintf("t%d", time.Now().UnixNano())
	now := time.Now()
	snapshot := func(realloc, pending, media int) string {
		return fmt.Sprintf(`# TYPE ironwatch_disk_smart_failed gauge
ironwatch_disk_smart_failed{device="/dev/sda",serial="WD-1"} 0
ironwatch_disk_smart_failed{device="/dev/sdb",serial="S3Z-2"} 1
ironwatch_disk_smart_failed{device="/dev/nvme0",serial="S4E-3"} 0
# TYPE ironwatch_disk_prefail gauge
ironwatch_disk_prefail{device="/dev/sda",serial="WD-1"} 0
ironwatch_disk_prefail{device="/dev/sdb",serial="S3Z-2"} 0
ironwatch_disk_prefail{device="/dev/nvme0",serial="S4E-3"} 1
# TYPE ironwatch_disk_reallocated_sectors gauge
ironwatch_disk_reallocated_sectors{device="/dev/sda",serial="WD-1"} %d
ironwatch_disk_reallocated_sectors{device="/dev/sdb",serial="S3Z-2"} 1931
# TYPE ironwatch_disk_pending_sectors gauge
ironwatch_disk_pending_sectors{device="/dev/sda",serial="WD-1"} 0
ironwatch_disk_pending_sectors{device="/dev/sdb",serial="S3Z-2"} %d
# TYPE ironwatch_disk_media_errors gauge
ironwatch_disk_media_errors{device="/dev/nvme0",serial="S4E-3"} %d
# TYPE ironwatch_disk_wear_percent gauge
ironwatch_disk_wear_percent{device="/dev/nvme0",serial="S4E-3"} 93
# TYPE ironwatch_disk_temperature_celsius gauge
ironwatch_disk_temperature_celsius{device="/dev/sda",serial="WD-1"} 32
ironwatch_disk_temperature_celsius{device="/dev/nvme0",serial="S4E-3"} 71
# TYPE ironwatch_raid_degraded gauge
ironwatch_raid_degraded{array="md0",kind="md"} 0
ironwatch_raid_degraded{array="tank",kind="zfs"} 1
# TYPE ironwatch_raid_rebuilding gauge
ironwatch_raid_rebuilding{array="md0",kind="md"} 0
ironwatch_raid_rebuilding{array="tank",kind="zfs"} 1
`, realloc, pending, media)
	}
	for _, s := range []struct {
		at                      time.Time
		realloc, pending, media int
	}{{now.Add(-6 * time.Hour), 0, 8, 1}, {now.Add(-time.Minute), 3, 2, 3}} {
		text := snapshot(s.realloc, s.pending, s.media)
		// sdc (healthy, serial C) and sdd (failing, serial D) swap their names after a reboot; D gains 4 sectors
		swap := `ironwatch_disk_reallocated_sectors{device="/dev/sdc",serial="C"} 0
ironwatch_disk_reallocated_sectors{device="/dev/sdd",serial="D"} 100
`
		if s.realloc > 0 {
			swap = `ironwatch_disk_reallocated_sectors{device="/dev/sdc",serial="D"} 104
ironwatch_disk_reallocated_sectors{device="/dev/sdd",serial="C"} 0
ironwatch_disk_reallocated_sectors{device="/dev/sde",serial="E"} 500
` // sde: a disk seen for the first time, with old reallocated sectors: no growth
		}
		text = strings.Replace(text, "# TYPE ironwatch_disk_pending_sectors", swap+"# TYPE ironwatch_disk_pending_sectors", 1)
		q := url.Values{"timestamp": {strconv.FormatInt(s.at.UnixMilli(), 10)}, "extra_label": {"tenant=" + tenant, "site=hq", "host=nas1"}}
		resp, err := http.Post(base+"/api/v1/import/prometheus?"+q.Encode(), "text/plain", strings.NewReader(text))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode/100 != 2 {
			t.Fatalf("import: %s", resp.Status)
		}
	}
	if resp, err := http.Get(base + "/internal/force_flush"); err == nil {
		resp.Body.Close()
	}
	query := func(q, subject string) string {
		t.Helper()
		resp, err := http.Get(base + "/api/v1/query?" + url.Values{"query": {q}, "time": {strconv.FormatInt(now.Unix(), 10)},
			"extra_filters[]": {`{tenant="` + tenant + `"}`}}.Encode())
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var body struct {
			Status, Error string
			Data          struct {
				Result []struct {
					Metric map[string]string `json:"metric"`
					Value  [2]any            `json:"value"`
				} `json:"result"`
			} `json:"data"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil || body.Status != "success" {
			t.Fatalf("%s: %v %s", q, err, body.Error)
		}
		got := map[string]string{}
		for _, r := range body.Data.Result {
			if r.Metric["host"] != "nas1" || r.Metric["site"] != "hq" {
				t.Errorf("%s: labels %v", q, r.Metric)
			}
			got[r.Metric[subject]] = r.Value[1].(string)
		}
		return fmt.Sprint(got)
	}
	for _, c := range []struct{ name, query, subject, want string }{
		{"smart", diskSMARTQuery, "device", "map[/dev/nvme0:1 /dev/sda:0 /dev/sdb:1]"},
		// sda: 3 more reallocated sectors, sdb: 6 fewer pending (rewritten), nvme0: 2 more media errors, sde: new;
		// after the swap the failing disk D (now sdc) is reported with its 4 new sectors, the healthy C (now sdd) not
		{"sectors", diskSectorsQuery, "device", "map[/dev/nvme0:2 /dev/sda:3 /dev/sdb:0 /dev/sdc:4 /dev/sdd:0 /dev/sde:0]"},
		{"wear", diskWearQuery, "device", "map[/dev/nvme0:93]"},
		{"temperature", diskTemperatureQuery, "device", "map[/dev/nvme0:71 /dev/sda:32]"},
		{"degraded", raidDegradedQuery, "array", "map[md0:0 tank:1]"},
		{"rebuild", raidRebuildQuery, "array", "map[md0:0 tank:1]"},
	} {
		if got := query(c.query, c.subject); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}
