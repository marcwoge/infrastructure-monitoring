// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package agentcfg

import (
	"strings"
	"testing"

	"ironwatch/internal/logproc"
)

// Syslog rules of extension packages run on collectors for the package's instances, and
// instances with an IP address get their name as host like SNMP devices.
func TestPackageSyslog(t *testing.T) {
	tg := samples()["site-collector"]
	tg.SyslogHosts = []SyslogHost{{Name: "ups-keller", Address: "10.0.0.50", Tenant: "acme"}}
	tg.LogRules = []logproc.Rule{{
		Name:  "package apc-ups: self_test",
		Spec:  logproc.Spec{Scope: logproc.Scope{Tenants: []string{"acme"}, Hosts: []string{"ups-keller"}, Sources: []string{"syslog"}}, Action: logproc.ActionExtract, Extract: &logproc.Extract{Format: logproc.FormatRegex, Pattern: `(?i)self-test (?P<result>passed|failed)`}},
		Set:   map[string]string{"event": "self_test"},
		Level: "warning",
		Match: `(?i)self-test`,
	}, {
		Name: "package apc-ups: on_battery",
		Spec: logproc.Spec{Scope: logproc.Scope{Tenants: []string{"other"}, Hosts: []string{"ups-x"}, Sources: []string{"syslog"}}, Action: logproc.ActionExtract},
		Set:  map[string]string{"event": "on_battery"},
	}}
	c := Generate(tg).Content
	for _, want := range []string{
		`regex         = "10\\.0\\.0\\.50"`, `replacement   = "ups-keller"`,
		`selector = "{host=~\"^(?:ups-keller)$\", source=~\"^(?:syslog)$\"} |~ \"(?i)self-test\" |~ \"(?i)self-test (?P<result>passed|failed)\""`,
		`(?P<iwf_result>passed|failed)`,
		"source   = \"iwf_event\"\n      template = \"self_test\"",
		`values = {result = "iwf_result", event = "iwf_event"}`,
		`values = {level = "warning"}`,
	} {
		if !strings.Contains(c, want) {
			t.Errorf("collector config misses %s\n%s", want, c[strings.Index(c, "loki.process \"ironwatch_rules\""):])
		}
	}
	if strings.Contains(c, "on_battery") {
		t.Error("rules of another tenant's instances must not reach this collector")
	}

	// two packages for one device: the address maps to one name (devices first, then the
	// first instance), the other package's rules still apply through the sender address
	tg.Devices = append(tg.Devices, Device{Name: "sw-dup", Address: "10.0.0.60", Tenant: "acme"})
	tg.SyslogHosts = []SyslogHost{{Name: "ups-a", Address: "10.0.0.50", Tenant: "acme"}, {Name: "ups-b", Address: "10.0.0.50", Tenant: "acme"}, {Name: "ups-c", Address: "10.0.0.60", Tenant: "acme"}}
	tg.LogRules[0].Spec.Scope.Hosts = []string{"ups-b"}
	tg.LogRules[0].SourceIPs = []string{"10.0.0.50"}
	c = Generate(tg).Content
	if strings.Contains(c, `replacement   = "ups-b"`) || strings.Contains(c, `replacement   = "ups-c"`) || !strings.Contains(c, `replacement   = "ups-a"`) || !strings.Contains(c, `replacement   = "sw-dup"`) {
		t.Errorf("one name per address expected:\n%s", c[strings.Index(c, `loki.relabel "syslog"`):strings.Index(c, `loki.source.syslog`)])
	}
	if !strings.Contains(c, `selector = "{source_ip=~\"^(?:10\\\\.0\\\\.0\\\\.50)$\", host!~\"^(?:ups-b)$\", source=~\"^(?:syslog)$\"} |~ \"(?i)self-test\"`) {
		t.Errorf("rule by sender address missing:\n%s", c[strings.Index(c, "loki.process \"ironwatch_rules\""):])
	}
}

// Unknown senders of the central collector get its default tenant; known senders keep their own,
// because their rules come after the default. Site collectors set no tenant at all (the gateway
// enforces their token's tenant) but name themselves for the list of unknown senders.
func TestSyslogDefaultTenant(t *testing.T) {
	s := samples()
	central := Generate(s["central-collector"]).Content
	relabel := central[strings.Index(central, `loki.relabel "syslog"`):strings.Index(central, `loki.source.syslog`)]
	def := strings.Index(relabel, "target_label  = \"tenant\"\n    replacement   = \"acme\"")
	known := strings.Index(relabel, "regex         = \"192\\\\.0\\\\.2\\\\.10\"\n    target_label  = \"tenant\"\n    replacement   = \"other\"")
	if def < 0 || known < 0 || def > known {
		t.Fatalf("default tenant must be set first and overwritten by known senders:\n%s", relabel)
	}
	if strings.Contains(central, `collector = `) {
		t.Error("lines of the central collector carry no collector label")
	}

	noDefault := s["central-collector"]
	noDefault.SyslogDefaultTenant = ""
	if c := Generate(noDefault).Content; strings.Contains(c, `replacement   = "acme"`) {
		t.Error("without a default tenant unknown senders stay without tenant")
	}

	site := s["site-collector"]
	site.SyslogDefaultTenant = "other" // ignored: never set by the service, and the gateway would overwrite it
	c := Generate(site).Content
	relabel = c[strings.Index(c, `loki.relabel "syslog"`):strings.Index(c, `loki.source.syslog`)]
	if strings.Contains(relabel, `"tenant"`) {
		t.Errorf("site collectors must not set tenants themselves:\n%s", relabel)
	}
	if strings.Count(c, `labels        = {source = "syslog", collector = "collector-hq"}`) != 2 {
		t.Error("site collector must label its syslog lines with its name")
	}
}
