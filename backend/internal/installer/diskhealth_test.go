// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package installer

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"ironwatch/internal/agentcfg"
)

// diskHealthScript returns the disk health helper as linux.sh installs it.
func diskHealthScript(t *testing.T) string {
	t.Helper()
	out, ok := Render("linux.sh", "http://ironwatch.example:8080", Options{})
	if !ok {
		t.Fatal("linux.sh not rendered")
	}
	s := string(out)
	start := "cat > /usr/local/lib/ironwatch/disk-health <<'EOF'\n"
	i := strings.Index(s, start)
	if i < 0 {
		t.Fatal("linux.sh does not install the disk health helper")
	}
	body := s[i+len(start):]
	end := strings.Index(body, "\nEOF\n")
	if end < 0 {
		t.Fatal("disk health helper not terminated")
	}
	return body[:end+1]
}

// runDiskHealth runs the helper with args and the file in testdata/diskhealth as input.
func runDiskHealth(t *testing.T, script, input string, args ...string) string {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	if _, err := exec.LookPath("awk"); err != nil {
		t.Skip("no awk")
	}
	path := filepath.Join(t.TempDir(), "disk-health")
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(sh, append([]string{path}, args...)...)
	if input != "" {
		f, err := os.Open(filepath.Join("testdata", "diskhealth", input))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		cmd.Stdin = f
	}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("disk-health %v < %s: %v", args, input, err)
	}
	return string(out)
}

// The SMART parser reads the grep-able JSON of smartctl 7 (--json=g). The samples are written in smartctl's format
// with the keys smartctl 7.3 prints for ATA, NVMe and SCSI disks; values are typical of each case.
func TestDiskHealthSMART(t *testing.T) {
	script := diskHealthScript(t)
	for _, c := range []struct{ file, name, want string }{
		{"ata-hdd-ok.json-g", "/dev/sda", `ironwatch_disk_info{device="/dev/sda",serial="WD-WCC7K1ABCDEF",type="hdd",model="WDC WD40EFRX-68N32N0"} 1
ironwatch_disk_smart_failed{device="/dev/sda",serial="WD-WCC7K1ABCDEF"} 0
ironwatch_disk_reallocated_sectors{device="/dev/sda",serial="WD-WCC7K1ABCDEF"} 0
ironwatch_disk_pending_sectors{device="/dev/sda",serial="WD-WCC7K1ABCDEF"} 0
ironwatch_disk_uncorrectable_sectors{device="/dev/sda",serial="WD-WCC7K1ABCDEF"} 0
ironwatch_disk_prefail{device="/dev/sda",serial="WD-WCC7K1ABCDEF"} 0
ironwatch_disk_temperature_celsius{device="/dev/sda",serial="WD-WCC7K1ABCDEF"} 32
ironwatch_disk_power_on_hours{device="/dev/sda",serial="WD-WCC7K1ABCDEF"} 35812
`},
		// overall health failed, reallocated sectors below their threshold now (pre-fail), pending sectors that
		// failed in the past only (an old-age attribute: no pre-fail)
		{"ata-ssd-failing.json-g", "/dev/sdb", `ironwatch_disk_info{device="/dev/sdb",serial="S3Z1NB0K812345X",type="ssd",model="Samsung SSD 860 EVO 500GB"} 1
ironwatch_disk_smart_failed{device="/dev/sdb",serial="S3Z1NB0K812345X"} 1
ironwatch_disk_reallocated_sectors{device="/dev/sdb",serial="S3Z1NB0K812345X"} 1931
ironwatch_disk_pending_sectors{device="/dev/sdb",serial="S3Z1NB0K812345X"} 8
ironwatch_disk_prefail{device="/dev/sdb",serial="S3Z1NB0K812345X"} 1
ironwatch_disk_temperature_celsius{device="/dev/sdb",serial="S3Z1NB0K812345X"} 39
ironwatch_disk_power_on_hours{device="/dev/sdb",serial="S3Z1NB0K812345X"} 57014
`},
		// NVMe: critical warning (spare below threshold) counts as pre-fail, percentage used is the wear
		{"nvme-worn.json-g", "/dev/nvme0", `ironwatch_disk_info{device="/dev/nvme0",serial="S4EWNX0R123456A",type="nvme",model="Samsung SSD 970 EVO Plus 1TB"} 1
ironwatch_disk_smart_failed{device="/dev/nvme0",serial="S4EWNX0R123456A"} 1
ironwatch_disk_prefail{device="/dev/nvme0",serial="S4EWNX0R123456A"} 1
ironwatch_disk_media_errors{device="/dev/nvme0",serial="S4EWNX0R123456A"} 3
ironwatch_disk_wear_percent{device="/dev/nvme0",serial="S4EWNX0R123456A"} 93
ironwatch_disk_temperature_celsius{device="/dev/nvme0",serial="S4EWNX0R123456A"} 71
ironwatch_disk_power_on_hours{device="/dev/nvme0",serial="S4EWNX0R123456A"} 30111
`},
		// SAS behind a RAID controller: SCSI model name, grown defect list as reallocated sectors
		{"sas-megaraid.json-g", "/dev/bus/0:megaraid,2", `ironwatch_disk_info{device="/dev/bus/0:megaraid,2",serial="ZC1ABCDE0000R7091XYZ",type="hdd",model="SEAGATE ST4000NM0025"} 1
ironwatch_disk_smart_failed{device="/dev/bus/0:megaraid,2",serial="ZC1ABCDE0000R7091XYZ"} 0
ironwatch_disk_prefail{device="/dev/bus/0:megaraid,2",serial="ZC1ABCDE0000R7091XYZ"} 0
ironwatch_disk_reallocated_sectors{device="/dev/bus/0:megaraid,2",serial="ZC1ABCDE0000R7091XYZ"} 4
ironwatch_disk_temperature_celsius{device="/dev/bus/0:megaraid,2",serial="ZC1ABCDE0000R7091XYZ"} 36
ironwatch_disk_power_on_hours{device="/dev/bus/0:megaraid,2",serial="ZC1ABCDE0000R7091XYZ"} 41870
`},
		// a sleeping disk is skipped (smartctl -n standby answers without values)
		{"standby.json-g", "/dev/sdc", ""},
		// quotes and backslashes never break the label values
		{"odd-name.json-g", "/dev/sdd", `ironwatch_disk_info{device="/dev/sdd",serial="X1",type="hdd",model="Odd 'Disk' / 1"} 1
ironwatch_disk_smart_failed{device="/dev/sdd",serial="X1"} 0
ironwatch_disk_prefail{device="/dev/sdd",serial="X1"} 0
`},
		// without a serial number the WWN identifies the disk
		{"wwn-only.json-g", "/dev/sde", `ironwatch_disk_info{device="/dev/sde",serial="wwn-5-3152-2788015622",type="hdd",model="ST2000DM008-2FR102"} 1
ironwatch_disk_smart_failed{device="/dev/sde",serial="wwn-5-3152-2788015622"} 0
ironwatch_disk_prefail{device="/dev/sde",serial="wwn-5-3152-2788015622"} 0
`},
	} {
		if got := runDiskHealth(t, script, c.file, "smart", c.name); got != c.want {
			t.Errorf("%s:\n%s\nwant:\n%s", c.file, got, c.want)
		}
	}
}

// A disk in standby keeps its last values, marked as standby: its series (and open alerts) do not end while it
// sleeps. Without known values a sleeping disk is left out.
func TestDiskHealthStandby(t *testing.T) {
	script := diskHealthScript(t)
	t.Setenv("DISK_HEALTH_STATE", t.TempDir())
	awake := runDiskHealth(t, script, "ata-ssd-failing.json-g", "disk", "/dev/sdb")
	if !strings.Contains(awake, `ironwatch_disk_smart_failed{device="/dev/sdb",serial="S3Z1NB0K812345X"} 1`) ||
		!strings.HasSuffix(awake, `ironwatch_disk_standby{device="/dev/sdb",serial="S3Z1NB0K812345X"} 0`+"\n") {
		t.Fatalf("awake:\n%s", awake)
	}
	asleep := runDiskHealth(t, script, "standby.json-g", "disk", "/dev/sdb")
	if want := strings.TrimSuffix(awake, "} 0\n") + "} 1\n"; asleep != want {
		t.Errorf("asleep:\n%s\nwant:\n%s", asleep, want)
	}
	if got := runDiskHealth(t, script, "standby.json-g", "disk", "/dev/sdc"); got != "" {
		t.Errorf("unknown disk in standby: %q", got)
	}
}

func TestDiskHealthRAID(t *testing.T) {
	script := diskHealthScript(t)
	want := `ironwatch_raid_info{array="md1",kind="md",level="raid5",state="active"} 1
ironwatch_raid_degraded{array="md1",kind="md"} 1
ironwatch_raid_rebuilding{array="md1",kind="md"} 1
ironwatch_raid_rebuild_progress_percent{array="md1",kind="md"} 23.4
ironwatch_raid_disks{array="md1",kind="md"} 4
ironwatch_raid_disks_active{array="md1",kind="md"} 3
ironwatch_raid_info{array="md0",kind="md",level="raid1",state="active"} 1
ironwatch_raid_degraded{array="md0",kind="md"} 0
ironwatch_raid_rebuilding{array="md0",kind="md"} 0
ironwatch_raid_disks{array="md0",kind="md"} 2
ironwatch_raid_disks_active{array="md0",kind="md"} 2
ironwatch_raid_info{array="md2",kind="md",level="raid1",state="active"} 1
ironwatch_raid_degraded{array="md2",kind="md"} 0
ironwatch_raid_rebuilding{array="md2",kind="md"} 0
ironwatch_raid_disks{array="md2",kind="md"} 2
ironwatch_raid_disks_active{array="md2",kind="md"} 2
ironwatch_raid_info{array="md3",kind="md",level="raid10",state="active"} 1
ironwatch_raid_degraded{array="md3",kind="md"} 0
ironwatch_raid_rebuilding{array="md3",kind="md"} 0
ironwatch_raid_disks{array="md3",kind="md"} 4
ironwatch_raid_disks_active{array="md3",kind="md"} 4
ironwatch_raid_info{array="md4",kind="md",level="raid0",state="active"} 1
ironwatch_raid_degraded{array="md4",kind="md"} 0
ironwatch_raid_rebuilding{array="md4",kind="md"} 0
ironwatch_raid_info{array="md9",kind="md",level="",state="inactive"} 1
ironwatch_raid_degraded{array="md9",kind="md"} 1
ironwatch_raid_rebuilding{array="md9",kind="md"} 0
`
	// md1 rebuilds onto a spare after a failed disk, md2 waits for its first write (resync=PENDING, no rebuild),
	// md3 runs a check (a scrub, no rebuild), md127 holds only spares (no array of its own), md9 did not start
	if got := runDiskHealth(t, script, "mdstat.txt", "mdstat"); got != want {
		t.Errorf("mdstat:\n%s\nwant:\n%s", got, want)
	}
	// Intel RST (IMSM): the metadata container md127 is always inactive and left out; the mirror inside it counts
	want = `ironwatch_raid_info{array="md126",kind="md",level="raid1",state="active"} 1
ironwatch_raid_degraded{array="md126",kind="md"} 0
ironwatch_raid_rebuilding{array="md126",kind="md"} 0
ironwatch_raid_disks{array="md126",kind="md"} 2
ironwatch_raid_disks_active{array="md126",kind="md"} 2
`
	if got := runDiskHealth(t, script, "mdstat-imsm.txt", "mdstat"); got != want {
		t.Errorf("mdstat with an IMSM container:\n%s\nwant:\n%s", got, want)
	}

	want = `ironwatch_raid_info{array="rpool",kind="zfs",level="zfs",state="ONLINE"} 1
ironwatch_raid_degraded{array="rpool",kind="zfs"} 0
ironwatch_raid_rebuilding{array="rpool",kind="zfs"} 0
ironwatch_raid_info{array="tank",kind="zfs",level="zfs",state="DEGRADED"} 1
ironwatch_raid_degraded{array="tank",kind="zfs"} 1
ironwatch_raid_rebuilding{array="tank",kind="zfs"} 1
ironwatch_raid_rebuild_progress_percent{array="tank",kind="zfs"} 16.57
ironwatch_raid_info{array="backup",kind="zfs",level="zfs",state="SUSPENDED"} 1
ironwatch_raid_degraded{array="backup",kind="zfs"} 1
ironwatch_raid_rebuilding{array="backup",kind="zfs"} 0
`
	// rpool scrubs (no rebuild), tank resilvers a replaced disk, backup is suspended after a finished resilver
	if got := runDiskHealth(t, script, "zpool-status.txt", "zpool"); got != want {
		t.Errorf("zpool status:\n%s\nwant:\n%s", got, want)
	}
}

var (
	promSample = regexp.MustCompile(`^[a-z_]+(\{[a-z_]+="[^"\\]*"(,[a-z_]+="[^"\\]*")*\})? -?[0-9.]+$`)
	promMeta   = regexp.MustCompile(`^# (HELP|TYPE) ([a-z_]+) .+$`)
)

// The textfile collector refuses a whole file with a repeated HELP/TYPE line, a family split in two or a series
// written twice: format groups the values of all disks and arrays into valid Prometheus text.
func TestDiskHealthFormat(t *testing.T) {
	script := diskHealthScript(t)
	var all strings.Builder
	for _, f := range []string{"ata-hdd-ok.json-g", "nvme-worn.json-g", "ata-hdd-ok.json-g"} { // the same disk twice
		all.WriteString(runDiskHealth(t, script, f, "smart", "/dev/"+strings.TrimSuffix(f, ".json-g")))
	}
	all.WriteString(runDiskHealth(t, script, "ata-hdd-ok.json-g", "smart", "/dev/ata-hdd-ok"))
	all.WriteString(runDiskHealth(t, script, "mdstat.txt", "mdstat"))
	all.WriteString(runDiskHealth(t, script, "zpool-status.txt", "zpool"))
	all.WriteString("ironwatch_disk_health_smartctl 1\nironwatch_disk_health_last_run_timestamp_seconds 1795850400\n")
	in := filepath.Join(t.TempDir(), "values")
	if err := os.WriteFile(in, []byte(all.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	path := filepath.Join(t.TempDir(), "disk-health")
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(sh, path, "format")
	f, _ := os.Open(in)
	defer f.Close()
	cmd.Stdin = f
	raw, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	out := string(raw)
	if !strings.HasSuffix(out, "\n") {
		t.Error("the file must end with a line feed")
	}
	families := map[string]bool{}
	series := map[string]bool{}
	current := ""
	for _, l := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		if m := promMeta.FindStringSubmatch(l); m != nil {
			if m[1] == "TYPE" {
				if families[m[2]] {
					t.Errorf("family %s twice", m[2])
				}
				families[m[2]] = true
			}
			current = m[2]
			continue
		}
		if !promSample.MatchString(l) {
			t.Errorf("invalid line %q", l)
			continue
		}
		name := regexp.MustCompile(`^[a-z_]+`).FindString(l)
		if name != current {
			t.Errorf("%s outside its family (%s)", l, current)
		}
		key := l[:strings.LastIndex(l, " ")]
		if series[key] {
			t.Errorf("series twice: %s", key)
		}
		series[key] = true
	}
	for _, want := range []string{
		"# HELP ironwatch_disk_smart_failed ", "# TYPE ironwatch_raid_degraded gauge\n", `ironwatch_disk_wear_percent{device="/dev/nvme-worn",serial="S4EWNX0R123456A"} 93`,
		`ironwatch_raid_rebuild_progress_percent{array="tank",kind="zfs"} 16.57`, "ironwatch_disk_health_smartctl 1\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("formatted values miss %q", want)
		}
	}
}

// linux.sh installs the helper as a hardened root service with a timer; it only collects while the agent's
// configuration names its directory, and the updater reports the module's key.
func TestLinuxDiskHealthInstall(t *testing.T) {
	out, _ := Render("linux.sh", "http://ironwatch.example:8080", Options{})
	s := string(out)
	for _, want := range []string{
		"install -d -m 0750 -o root -g alloy " + agentcfg.DiskHealthDir["linux"],
		"out_dir=" + agentcfg.DiskHealthDir["linux"] + "\n",
		`if ! grep -qs "$out_dir" "$module"; then`,
		"ExecStart=/usr/local/lib/ironwatch/disk-health",
		"PrivateNetwork=yes",
		"NoNewPrivileges=yes",
		"OnUnitActiveSec=5min",
		"systemctl enable --now ironwatch-disk-health.timer",
		"smartctl --json=g -a -n standby",
		`| disk "$name"`,
		"install -d -m 0700 /var/lib/ironwatch/disk-health-state",
		"add disks",
		"if ! systemd-detect-virt -cq 2>/dev/null; then",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("linux.sh misses %s", want)
		}
	}
	// smartctl needs the disks: the service must not hide them
	if strings.Contains(s, "PrivateDevices=") {
		t.Error("PrivateDevices hides the disks from smartctl")
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	// the updater's test for software RAID arrays
	md := regexp.MustCompile(`grep -qs '[^']+' /proc/mdstat`).FindString(s)
	if md == "" {
		t.Fatal("no mdstat test in the updater")
	}
	for file, found := range map[string]bool{"mdstat.txt": true, "zpool-status.txt": false} {
		cmd := strings.Replace(md, "/proc/mdstat", filepath.Join("testdata", "diskhealth", file), 1)
		if err := exec.Command(sh, "-c", cmd).Run(); (err == nil) != found {
			t.Errorf("%s: arrays found = %v", file, err == nil)
		}
	}
}

// windows.ps1 reports the module's key for storage pools and physical disks and installs the scheduled task that
// writes the values for the agent's textfile collector.
func TestWindowsDiskHealthInstall(t *testing.T) {
	out, _ := Render("windows.ps1", "http://ironwatch.example:8080", Options{})
	s := string(out)
	for _, want := range []string{
		`$found += "disks"`,
		"Get-StoragePool -IsPrimordial $false",
		"Get-StorageReliabilityCounter",
		"Get-VirtualDisk",
		`Register-ScheduledTask -TaskName "Ironwatch disk health"`,
		`Contains("Ironwatch/textfile")`,
		`(New-TimeSpan -Minutes 5)`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("windows.ps1 misses %s", want)
		}
	}
	if !strings.HasSuffix(agentcfg.DiskHealthDir["windows"], "Ironwatch/textfile") {
		t.Error("the scheduled task looks for Ironwatch/textfile in the configuration")
	}
}
