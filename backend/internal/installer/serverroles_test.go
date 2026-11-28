// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package installer

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"ironwatch/internal/agentcfg"
)

// serverRolesScript returns the server roles helper as windows.ps1 installs it.
func serverRolesScript(t *testing.T) string {
	t.Helper()
	out, ok := Render("windows.ps1", "http://ironwatch.example:8080", Options{})
	if !ok {
		t.Fatal("windows.ps1 not rendered")
	}
	s := strings.ReplaceAll(string(out), "\r\n", "\n")
	start := "$serverRoles = @'\n"
	i := strings.Index(s, start)
	if i < 0 {
		t.Fatal("windows.ps1 does not install the server roles helper")
	}
	body := s[i+len(start):]
	end := strings.Index(body, "\n'@\n")
	if end < 0 {
		t.Fatal("server roles helper not terminated")
	}
	return body[:end+1]
}

// powershell finds PowerShell 7 (pwsh, preinstalled on the CI runners) or Windows PowerShell.
func powershell(t *testing.T) string {
	t.Helper()
	for _, name := range []string{"pwsh", "powershell"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	if os.Getenv("CI") != "" {
		t.Fatal("PowerShell (pwsh) missing on the CI runner: the server roles helper would go untested")
	}
	t.Skip("no PowerShell")
	return ""
}

// fixture reads testdata/serverroles/roles.json, replaces "@file:name" by the content of that recorded output and
// lets edit change the values.
func fixture(t *testing.T, edit func(map[string]any)) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "serverroles", "roles.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	var expand func(x any) any
	expand = func(x any) any {
		switch y := x.(type) {
		case string:
			if name, ok := strings.CutPrefix(y, "@file:"); ok {
				b, err := os.ReadFile(filepath.Join("testdata", "serverroles", name))
				if err != nil {
					t.Fatal(err)
				}
				return string(b)
			}
		case map[string]any:
			for k, z := range y {
				y[k] = expand(z)
			}
		case []any:
			for k, z := range y {
				y[k] = expand(z)
			}
		}
		return x
	}
	expand(v)
	if edit != nil {
		edit(v)
	}
	b, _ := json.Marshal(v)
	path := filepath.Join(t.TempDir(), "roles.json")
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// runServerRoles formats the values of a fixture with the helper's -Fixture mode (no system is queried).
func runServerRoles(t *testing.T, ps, script, fixture string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "server-roles.ps1")
	if err := os.WriteFile(path, []byte(script), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", path, "-Fixture", fixture)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("server-roles -Fixture: %v %s", err, out)
	}
	return string(out)
}

// checkPromText checks what the textfile collector demands: one TYPE line per family before its series, every
// series once, valid lines, a line feed at the end.
func checkPromText(t *testing.T, out string) {
	t.Helper()
	if !strings.HasSuffix(out, "\n") {
		t.Error("the file must end with a line feed")
	}
	families, series := map[string]bool{}, map[string]bool{}
	current := ""
	for _, l := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		if m := promMeta.FindStringSubmatch(l); m != nil {
			if families[m[2]] {
				t.Errorf("family %s twice", m[2])
			}
			families[m[2]] = true
			current = m[2]
			continue
		}
		if !promSample.MatchString(l) {
			t.Errorf("invalid line %q", l)
			continue
		}
		if name := regexp.MustCompile(`^[a-z_]+`).FindString(l); name != current {
			t.Errorf("%s outside its family (%s)", l, current)
		}
		key := l[:strings.LastIndex(l, " ")]
		if series[key] {
			t.Errorf("series twice: %s", key)
		}
		series[key] = true
	}
}

// The helper turns recorded values of all four roles into Prometheus text: repadmin's CSV (CRLF, naming contexts
// with commas), w32tm's sample line, DHCP scopes and failover, Hyper-V VMs with odd and duplicate names.
func TestServerRolesFormat(t *testing.T) {
	ps := powershell(t)
	script := serverRolesScript(t)
	out := runServerRoles(t, ps, script, fixture(t, nil))
	checkPromText(t, out)
	for _, want := range []string{
		`ironwatch_server_role{role="adds"} 1`,
		"ironwatch_ad_replication_query_ok 1\n",
		`ironwatch_server_role_query_ok{role="Active Directory"} 1`,
		`ironwatch_server_role_query_ok{role="Hyper-V"} 1`,
		`ironwatch_ad_replication_failures{partner="DC02",partition="CN=Schema,CN=Configuration,DC=example,DC=com"} 0`,
		`ironwatch_ad_replication_failures{partner="DC03",partition="DC=example,DC=com"} 14`,
		`ironwatch_ad_replication_last_result{partner="DC03",partition="DC=DomainDnsZones,DC=example,DC=com"} 1722`,
		"ironwatch_ad_is_pdc 0\n",
		`ironwatch_ad_pdc_offset_seconds{pdc="dc02.example.com"} 0.0123456`,
		"ironwatch_ad_sysvol_shared 1\n",
		`ironwatch_dns_zone_answers{zone="branch.example.com"} 0`,
		`ironwatch_dhcp_scope_info{scope="10.0.10.0",name="Gäste 'WLAN'",state="active"} 1`,
		`ironwatch_dhcp_scope_in_use_percent{scope="10.0.0.0"} 92.4`,
		`ironwatch_dhcp_scope_addresses_free{scope="10.0.0.0"} 19`,
		`ironwatch_dhcp_failover_normal{relationship="dhcp01-dhcp02"} 0`,
		`ironwatch_dhcp_failover_info{relationship="dhcp01-dhcp02",partner="dhcp02.example.com",mode="loadbalance",state="communicationinterrupted"} 1`,
		// quotes and backslashes in names are replaced, duplicate names get the start of the VM's ID
		`ironwatch_hyperv_vm_info{vm="Web 'Prod'/01",state="running"} 1`,
		`ironwatch_hyperv_vm_running{vm="Archiv (aaaaaaaa)"} 0`,
		`ironwatch_hyperv_vm_info{vm="Archiv (bbbbbbbb)",state="saved"} 1`,
		`ironwatch_hyperv_vm_heartbeat_ok{vm="DC02"} 1`,
		`ironwatch_hyperv_vm_heartbeat_ok{vm="Web 'Prod'/01"} 0`,
		`ironwatch_hyperv_replication_critical{vm="Web 'Prod'/01"} 1`,
		`ironwatch_hyperv_replication_warning{vm="Archiv (bbbbbbbb)"} 1`,
		`ironwatch_hyperv_checkpoints{vm="Web 'Prod'/01"} 2`,
		`ironwatch_hyperv_checkpoint_oldest_age_days{vm="Web 'Prod'/01"} 14`,
		`ironwatch_hyperv_checkpoint_oldest_age_days{vm="Linux-Test"} 1`,
		`ironwatch_hyperv_vms{state="running"} 3`,
		"ironwatch_server_roles_last_run_timestamp_seconds 1795867200\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s", want)
		}
	}
	for _, unwanted := range []string{
		`ironwatch_dhcp_scope_in_use_percent{scope="10.0.20.0"}`, // inactive scope
		`ironwatch_hyperv_vm_heartbeat_ok{vm="Linux-Test"}`,      // never had contact (no integration services)
		`ironwatch_hyperv_vm_heartbeat_ok{vm="Archiv`,            // switched off
		`ironwatch_hyperv_replication_critical{vm="Linux-Test"}`, // not replicated
		`ironwatch_hyperv_checkpoint_oldest_age_days{vm="DC02"}`, // no checkpoint
	} {
		if strings.Contains(out, unwanted) {
			t.Errorf("unexpected %s", unwanted)
		}
	}
}

// w32tm prints the offset with the decimal separator of the system's language; an error line gives no value. When
// repadmin failed, the query is reported as failed (no replication alert from missing values).
func TestServerRolesADVariants(t *testing.T) {
	ps := powershell(t)
	script := serverRolesScript(t)
	ad := func(change map[string]any) func(map[string]any) {
		return func(v map[string]any) {
			v["roles"] = []string{"adds"}
			a := v["ad"].(map[string]any)
			for k, x := range change {
				a[k] = x
			}
		}
	}
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join("testdata", "serverroles", name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for _, c := range []struct {
		name           string
		change         map[string]any
		want, unwanted []string
	}{
		{"german offset", map[string]any{"w32tm": read("w32tm-de.txt")},
			[]string{`ironwatch_ad_pdc_offset_seconds{pdc="dc02.example.com"} -1.5234` + "\n"}, nil},
		{"w32tm error", map[string]any{"w32tm": read("w32tm-error.txt")}, nil, []string{"ironwatch_ad_pdc_offset_seconds"}},
		{"this is the PDC", map[string]any{"isPdc": true, "w32tm": nil}, []string{"ironwatch_ad_is_pdc 1\n"}, []string{"ironwatch_ad_pdc_offset_seconds"}},
		{"repadmin failed", map[string]any{"repadmin": nil},
			[]string{"ironwatch_ad_replication_query_ok 0\n", `ironwatch_server_role_query_ok{role="Active Directory"} 0`},
			[]string{"ironwatch_ad_replication_failures"}},
		{"SYSVOL not shared", map[string]any{"shares": []string{"NETLOGON"}}, []string{"ironwatch_ad_sysvol_shared 0\n"}, nil},
		{"SYSVOL not ready", map[string]any{"sysvolReady": 0}, []string{"ironwatch_ad_sysvol_shared 0\n"}, nil},
	} {
		out := runServerRoles(t, ps, script, fixture(t, ad(c.change)))
		checkPromText(t, out)
		for _, w := range c.want {
			if !strings.Contains(out, w) {
				t.Errorf("%s: missing %s in\n%s", c.name, w, out)
			}
		}
		for _, u := range append(c.unwanted, "ironwatch_dhcp", "ironwatch_hyperv", "ironwatch_dns") {
			if strings.Contains(out, u) {
				t.Errorf("%s: unexpected %s", c.name, u)
			}
		}
	}
	// a role whose query failed (module missing, timeout) reports only that
	out := runServerRoles(t, ps, script, fixture(t, func(v map[string]any) {
		v["roles"] = []string{"windhcp", "hyperv"}
		v["dhcp"] = map[string]any{"queried": false, "scopes": []any{}, "failover": []any{}}
		v["hyperv"] = map[string]any{"queried": false, "vms": []any{}}
	}))
	checkPromText(t, out)
	if !strings.Contains(out, "ironwatch_dhcp_query_ok 0\n") || !strings.Contains(out, "ironwatch_hyperv_query_ok 0\n") || strings.Contains(out, "ironwatch_ad_") ||
		!strings.Contains(out, `ironwatch_server_role_query_ok{role="DHCP server"} 0`) || !strings.Contains(out, `ironwatch_server_role_query_ok{role="Hyper-V"} 0`) {
		t.Errorf("failed queries:\n%s", out)
	}
}

// windows.ps1 reports the installed roles and installs the scheduled task; the helper only reads.
func TestWindowsServerRolesInstall(t *testing.T) {
	out, _ := Render("windows.ps1", "http://ironwatch.example:8080", Options{})
	s := string(out)
	for _, want := range []string{
		`if ($installed -contains "NTDS") { $found += "adds" }`,
		`if ($installed -contains "DNS") { $found += "windns" }`,
		`if ($installed -contains "DHCPServer") { $found += "windhcp" }`,
		`if ($installed -contains "vmms") { $found += "hyperv" }`,
		`Register-ScheduledTask -TaskName "Ironwatch server roles"`,
		`$rolesSettings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 4)`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("windows.ps1 misses %s", want)
		}
	}
	for _, f := range []string{"adds", "windns", "windhcp", "hyperv"} {
		if svc, ok := agentcfg.LookupService(f); !ok || svc.OS != "windows" {
			t.Errorf("found=%s unknown to the server", f)
		}
	}
	script := serverRolesScript(t)
	// the task reads the roles from the configuration's marker line and writes where the textfile collector reads
	if !strings.Contains(script, "'"+regexp.QuoteMeta(agentcfg.ServerRolesMarker)+" ([a-z ]+)'") {
		t.Error("the helper does not look for agentcfg.ServerRolesMarker")
	}
	if !strings.Contains(script, `$outDir = Join-Path $dir "roles"`) || !strings.HasSuffix(agentcfg.ServerRolesDir, "/Ironwatch/roles") {
		t.Error("the helper writes elsewhere than agentcfg.ServerRolesDir")
	}
	// strictly read-only: no cmdlet that changes something, except replacing its own output file; the tools only show
	writing := regexp.MustCompile(`\b(Set|Remove|Stop|Start|Restart|Suspend|Resume|Enable|Disable|Add|Clear|Reset|Repair|Sync|Update|Checkpoint|Export|Move|Rename|Save|Install|Uninstall|Register|Unregister|Grant|Revoke|Mount|Dismount)-[A-Z][A-Za-z]+`)
	for _, m := range writing.FindAllString(script, -1) {
		if m != "Remove-Item" && m != "Move-Item" && m != "Add-Metric" {
			t.Errorf("the helper changes something: %s", m)
		}
	}
	for _, m := range regexp.MustCompile(`Invoke-Tool \([^)]*\) "([^"]*)"`).FindAllStringSubmatch(script, -1) {
		if !strings.HasPrefix(m[1], "/showrepl ") && !strings.HasPrefix(m[1], "/stripchart ") {
			t.Errorf("tool call %q", m[1])
		}
	}
	// repadmin may end with an error code exactly when partners fail: its CSV is read whenever it is there
	if !strings.Contains(script, `if ($r -and "$($r.Output)".Contains("showrepl_")) { $d.repadmin = $r.Output }`) || strings.Contains(script, "ExitCode -eq 0") {
		t.Error("repadmin's output is dropped on a non-zero exit code")
	}
	if !strings.Contains(script, "[Environment]::Exit(0)") {
		t.Error("a hanging query would keep the task running")
	}
}
