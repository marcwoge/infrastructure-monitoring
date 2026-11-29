// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package agentcfg

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"ironwatch/internal/logproc"
)

// sampleRules: masking for one tenant's journal and files, an extraction for one host, and a mask for all.
func sampleRules() []logproc.Rule {
	rules := []logproc.Rule{
		{Name: "duration", Spec: logproc.Spec{Action: logproc.ActionExtract, Scope: logproc.Scope{Hosts: []string{"srv-lin-01", "fw-01"}},
			Extract: &logproc.Extract{Format: logproc.FormatRegex, Pattern: `took (?P<duration_ms>\d+)ms`}}},
		{Name: "e-mail", Spec: logproc.Spec{Action: logproc.ActionMask, Scope: logproc.Scope{Tenants: []string{"acme"}, Sources: []string{"journal", "file", "syslog"}},
			Mask: &logproc.Mask{Preset: logproc.PresetEmail, Mode: logproc.ModeHash}}},
		{Name: "status", Spec: logproc.Spec{Action: logproc.ActionExtract, Extract: &logproc.Extract{Format: logproc.FormatLogfmt, Fields: []logproc.Field{{Name: "status"}, {Name: "path", Key: "req.path"}}}}},
		{Name: "secrets", Spec: logproc.Spec{Action: logproc.ActionMask, Mask: &logproc.Mask{Preset: logproc.PresetSecret, Mode: logproc.ModeRedact}}},
	}
	for _, r := range rules {
		if err := r.Spec.Validate(); err != nil {
			panic(err)
		}
	}
	return rules
}

// samples are written to $IRONWATCH_AGENTCFG_DUMP (if set) to validate them with `alloy validate`.
func samples() map[string]Target {
	return map[string]Target{
		"linux-server": {
			Kind: KindServer, AgentID: "srv-lin-01", OS: "linux", Site: "hq", Tenant: "acme",
			MetricsURL: "http://ironwatch:8080/ingest/metrics", LogsURL: "http://ironwatch:8080/ingest/logs", Token: "iw_abc",
			LogRules: sampleRules(), LogSalt: "5a17",
			Modules: []Module{
				{Key: "a", Type: ModLogFiles, Paths: []string{"/opt/app/logs/*.log", "/var/log/nginx/*.log"}},
				{Key: "n", Type: ModPrometheus, Label: "nifi", Secret: map[string]string{"dsn": "https://mon:pw@localhost:8443/nifi-api/flow/metrics/prometheus?format=text"}},
				{Key: "b", Type: ModPostgres, Label: "erp-db", Secret: map[string]string{"dsn": `postgresql://mon:p"w@localhost:5432/postgres?sslmode=disable`}},
				{Key: "c", Type: ModMySQL, Secret: map[string]string{"dsn": "mon:pw@(localhost:3306)/"}},
				{Key: "r", Type: ModRedis, Label: "cache", Secret: map[string]string{"dsn": "redis://ironwatch:s3cr%22et@localhost:6379"}},
				{Key: "o", Type: ModMongoDB, Secret: map[string]string{"dsn": "mongodb://ironwatch:pw@localhost:27017/admin"}},
				{Key: "d", Type: ModDocker},
				{Key: "w", Type: ModApache, Paths: []string{"/var/log/apache2/*.log"}},
				{Key: "x", Type: ModNginx, Paths: []string{"/var/log/nginx/*.log"}, Secret: map[string]string{"dsn": "http://127.0.0.1:9113/metrics"}},
				{Key: "h", Type: ModHAProxy},
				{Key: "t", Type: ModTraefik, Label: "edge", Secret: map[string]string{"dsn": "https://mon:pw@127.0.0.1:8082/metrics"}},
				{Key: "y", Type: ModCaddy},
				{Key: "z", Type: ModDiskHealth},
				{Key: "i", Type: ModImageScan, ScanHours: 12},
			},
		},
		"linux-container": {
			Kind: KindServer, AgentID: "ct-lin-01", OS: "linux", Site: "hq", Container: true,
			MetricsURL: "http://ironwatch:8080/ingest/metrics", LogsURL: "http://ironwatch:8080/ingest/logs", Token: "iw_abc",
			Modules: []Module{{Key: "d", Type: ModDocker}},
		},
		"windows-server": {
			Kind: KindServer, AgentID: "srv-win-01", OS: "windows", Site: "hq",
			MetricsURL: "http://ironwatch:8080/ingest/metrics", LogsURL: "http://ironwatch:8080/ingest/logs", Token: "iw_abc",
			Modules: []Module{
				{Key: "a", Type: ModIIS},
				{Key: "b", Type: ModMSSQL, Label: "sql01", Secret: map[string]string{"dsn": "sqlserver://mon:pw@localhost:1433"}},
				{Key: "c", Type: ModLogFiles, Paths: []string{`D:\Apps\Log\*.txt`}},
				{Key: "z", Type: ModDiskHealth},
				{Key: "r1", Type: ModHyperV},
				{Key: "r2", Type: ModADDS},
				{Key: "r3", Type: ModWinDNS},
				{Key: "r4", Type: ModWinDHCP},
			},
		},
		"site-collector": {
			Kind: KindCollector, AgentID: "collector-hq", Site: "hq", Tenant: "acme", LogRules: sampleRules(), LogSalt: "5a17",
			MetricsURL: "http://ironwatch:8080/ingest/metrics", LogsURL: "http://ironwatch:8080/ingest/logs", Token: "iw_abc",
			Devices: []Device{
				{Name: "sw-core", Address: "10.0.0.2", Tenant: "acme", Site: "hq", Modules: "system,if_mib", SNMP: SNMPAuth{Version: "2c", Community: "s3cret"}},
				{Name: "fw-01", Address: "10.0.0.1", Tenant: "acme", Site: "hq", Modules: "system,if_mib", SNMP: SNMPAuth{Version: "3", Username: "mon", AuthProtocol: "SHA256", AuthPassword: "a:b", PrivProtocol: "AES", PrivPassword: "c#d"}},
			},
			Checks: []Check{{Name: "intranet", Tenant: "acme", Type: "http", Target: "https://intranet.acme.local"}},
		},
		"central-collector": {
			Kind: KindCentral, AgentID: "central", LogRules: sampleRules(), LogSalt: "5a17",
			MetricsURL: "http://victoriametrics:8428/api/v1/write", LogsURL: "http://victorialogs:9428/insert/loki/api/v1/push",
			BasicAuthUser: "ironwatch", MetricsPasswordFile: "/run/ironwatch/collector/victoriametrics_password",
			LogsPasswordFile:    "/run/ironwatch/collector/victorialogs_password",
			SyslogHosts:         []SyslogHost{{Name: "fw-dmz", Address: "192.0.2.10", Tenant: "other"}},
			SyslogDefaultTenant: "acme",
			Checks: []Check{
				{Name: "website", Tenant: "acme", Type: "http", Target: "https://www.example.com"},
				{Name: "smtp", Tenant: "acme", Type: "tcp", Target: "mail.example.com:25"},
				{Name: "gateway", Tenant: "other", Type: "icmp", Target: "8.8.8.8"},
			},
		},
	}
}

func TestGenerate(t *testing.T) {
	dump := os.Getenv("IRONWATCH_AGENTCFG_DUMP")
	for name, target := range samples() {
		t.Run(name, func(t *testing.T) {
			r := Generate(target)
			if len(r.Hash) != 64 || r.Hash != Generate(target).Hash {
				t.Fatal("hash must be stable")
			}
			if dump != "" {
				if err := os.WriteFile(filepath.Join(dump, name+".alloy"), []byte(r.Content), 0o644); err != nil {
					t.Fatal(err)
				}
				mod := GenerateModule(target).Content + "\nagent \"main\" { }\n"
				if err := os.WriteFile(filepath.Join(dump, name+".module.alloy"), []byte(mod), 0o644); err != nil {
					t.Fatal(err)
				}
			}
		})
	}

	s := samples()
	win := Generate(s["windows-server"]).Content
	for _, want := range []string{`"memory"`, `"iis"`, `C:/inetpub/logs`, `D:\\Apps\\Log\\*.txt`, `eventlog_name          = "Security"`, `connection_string = "sqlserver://`, `replacement  = "sql01"`, `os   = "windows"`} {
		if !strings.Contains(win, want) {
			t.Errorf("windows config misses %s", want)
		}
	}
	lin := Generate(s["linux-server"]).Content
	for _, want := range []string{`prometheus.exporter.unix "host"`, `loki.source.journal`, `"/opt/app/logs/*.log"`, `"/var/log/*.log"`, `p\"w@localhost`, `bearer_token = "iw_abc"`} {
		if !strings.Contains(lin, want) {
			t.Errorf("linux config misses %s", want)
		}
	}
	for _, want := range []string{`"__metrics_path__" = "/nifi-api/flow/metrics/prometheus"`, `"__param_format" = "text"`, `username = "mon"`, `"instance" = "nifi"`, `enable_collectors = ["systemd"]`, `forward_to    = [loki.process.files.receiver]`, `template = "{{ ToLower .Value }}"`} {
		if !strings.Contains(lin, want) {
			t.Errorf("linux config misses %s", want)
		}
	}
	for _, want := range []string{`prometheus.exporter.cadvisor "docker"`, `loki.source.docker "containers"`, `forward_to = [loki.process.containers.receiver]`, `replacement = "compose_$1"`} {
		if !strings.Contains(lin, want) {
			t.Errorf("linux config misses %s", want)
		}
	}
	if strings.Contains(lin, "cgroup") {
		t.Error("CPU from the root cgroup only in containers")
	}
	lxc := s["linux-server"]
	lxc.Container = true
	if c := Generate(lxc).Content; !strings.Contains(c, `prometheus.exporter.cadvisor "cgroup"`) || !strings.Contains(c, `"ironwatch_container_cpu_seconds_total"`) {
		t.Error("container CPU config missing")
	}
	winDocker := s["windows-server"]
	winDocker.Modules = append(winDocker.Modules, Module{Key: "d", Type: ModDocker})
	if strings.Contains(Generate(winDocker).Content, "cadvisor") {
		t.Error("the Docker module is Linux-only")
	}
	if !strings.Contains(win, `forward_to             = [loki.process.eventlog.receiver]`) {
		t.Error("windows event logs must pass the level stage")
	}
	coll := Generate(s["site-collector"]).Content
	for _, want := range []string{`config_merge_strategy = "merge"`, `community: \"s3cret\"`, `security_level: authPriv`, `target "dev_1_fw_01"`, `os = "network"`, `regex         = "10\\.0\\.0\\.2"`, `module  = "http_2xx"`, `prometheus.exporter.self`} {
		if !strings.Contains(coll, want) {
			t.Errorf("collector config misses %s", want)
		}
	}
	central := Generate(s["central-collector"]).Content
	if strings.Contains(central, "bearer_token") || strings.Contains(central, "external_labels") || strings.Contains(central, "prometheus.exporter.self") {
		t.Error("central collector must write directly without token and per-target labels")
	}
	for _, want := range []string{`password_file = "/run/ironwatch/collector/victoriametrics_password"`, `password_file = "/run/ironwatch/collector/victorialogs_password"`, `username      = "ironwatch"`} {
		if !strings.Contains(central, want) {
			t.Errorf("central collector config misses %s", want)
		}
	}
	if strings.Contains(coll, "basic_auth") {
		t.Error("site collectors authenticate at the gateway with their token only")
	}
	if !strings.Contains(central, `module  = "icmp"`) || !strings.Contains(central, `tenant = "other"`) {
		t.Error("central checks missing")
	}
	// a changed module changes the hash
	changed := s["linux-server"]
	changed.Modules = changed.Modules[:1]
	if Generate(changed).Hash == Generate(s["linux-server"]).Hash {
		t.Error("hash must change with the config")
	}
}

func TestLogRules(t *testing.T) {
	s := samples()
	lin := Generate(s["linux-server"]).Content
	if strings.Contains(lin, "forward_to    = [loki.write.ironwatch.receiver]") || strings.Count(lin, "[loki.write.ironwatch.receiver]") != 1 {
		t.Error("all log pipelines must go through the rules, and only the rules to the sink")
	}
	for _, want := range []string{`forward_to    = [loki.process.ironwatch_rules.receiver]`, `loki.process "ironwatch_rules" {`, `// e-mail`,
		`selector = "{source=~\"^(?:journal|file|syslog)$\"}"`, `Sha2Hash \"5a17\"`, `(?P<iwf_duration_ms>\\d+)`, `stage.logfmt {`} {
		if !strings.Contains(lin, want) {
			t.Errorf("linux config misses %s", want)
		}
	}
	// masks come before extractions, whatever the stored order
	if strings.Index(lin, "// secrets") > strings.Index(lin, "// duration") || strings.Index(lin, "// e-mail") > strings.Index(lin, "// status") {
		t.Error("masks must run first")
	}
	// another tenant / host: only the rules for everyone
	other := s["linux-server"]
	other.Tenant, other.AgentID = "other", "srv-other"
	o := Generate(other).Content
	if strings.Contains(o, "// e-mail") || strings.Contains(o, "// duration") || !strings.Contains(o, "// secrets") || !strings.Contains(o, "// status") {
		t.Errorf("scope not resolved for servers:\n%s", o[strings.Index(o, "loki.process \"ironwatch_rules\""):])
	}
	// site collector: hosts are devices, matched per line
	coll := Generate(s["site-collector"]).Content
	if !strings.Contains(coll, `selector = "{host=~\"^(?:srv-lin-01|fw-01)$\"}"`) {
		t.Error("collector must match hosts per line")
	}
	// central collector: tenant per line as well
	central := Generate(s["central-collector"]).Content
	if !strings.Contains(central, `selector = "{tenant=~\"^(?:acme)$\", source=~\"^(?:journal|file|syslog)$\"}"`) {
		t.Error("central collector must match tenants per line")
	}
	// no rules: unchanged pipelines
	plain := s["windows-server"]
	if c := Generate(plain).Content; strings.Contains(c, "ironwatch_rules") {
		t.Error("no rules block without rules")
	}
}

func TestLevelPattern(t *testing.T) {
	re := regexp.MustCompile(LevelPattern)
	for line, want := range map[string]string{
		"2026-10-15T16:34:39+00:00 ERROR something failed":                        "ERROR",
		`ts=2026-10-15T16:37:48.27Z level=warn msg="disk almost full"`:            "warn",
		"[Info] connection error, retrying":                                       "Info",
		"Oct 15 12:00:00 host sshd[1]: Accepted publickey":                        "",
		"GET /error-page 200":                                                     "",
		"2026-11-23 13:28:19 status half-configured libgpg-error-l10n:all 1.51-4": "",
		"PHP Notice in error_log":                                                 "Notice",
		"[2026-11-23T12:08:24,492][ERROR][o.o.s.a.s.SinkProvider] x":              "ERROR",
		"2026-11-23T12:08:08.939Z\tERROR\t[publisher_pipeline_output]":            "ERROR",
		"ERROR: could not extend file":                                            "ERROR",
		strings.Repeat("x", 90) + " ERROR late":                                   "",
		"informational notice":                                                    "notice",
	} {
		got := ""
		if m := re.FindStringSubmatch(line); m != nil {
			got = m[re.SubexpIndex("level")]
		}
		if got != want {
			t.Errorf("%q: level %q, want %q", line, got, want)
		}
	}
}
