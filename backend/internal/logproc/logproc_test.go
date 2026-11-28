// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package logproc

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func mask(preset, mode string) Rule {
	return Rule{Name: preset, Spec: Spec{Action: ActionMask, Mask: &Mask{Preset: preset, Mode: mode}}}
}

func TestMaskPresets(t *testing.T) {
	for _, c := range []struct{ preset, in, want string }{
		{PresetEmail, "login by Bob.Smith+x@mail.example.co.uk failed", "login by <email> failed"},
		{PresetEmail, "user@localhost and a@b", "user@localhost and a@b"},
		{PresetIPv4, "from 192.168.1.20 port 22, version 1.2.3 and 256.1.1.1", "from <ip> port 22, version 1.2.3 and 256.1.1.1"},
		{PresetIPv6, "from 2001:db8::1 and fe80::a:b:c:d", "from <ip> and <ip>"},
		{PresetIPv6, "at 12:30:45, mac aa:bb:cc:dd:ee:ff, std::string", "at 12:30:45, mac aa:bb:cc:dd:ee:ff, std::string"},
		{PresetIPv6, "2001:0db8:0000:0000:0000:ff00:0042:8329 ok", "<ip> ok"},
		{PresetIBAN, "IBAN DE89 3704 0044 0532 0130 00 paid", "IBAN <iban> paid"},
		{PresetSecret, `password=hunter2 user=bob api_key: "abc123" Authorization: Bearer eyJ.x-y_z`, `password=<secret> user=bob api_key: "<secret>" Authorization: Bearer <secret>`},
	} {
		r := mask(c.preset, ModeRedact)
		if err := r.Spec.Validate(); err != nil {
			t.Fatal(err)
		}
		if got := Apply([]Rule{r}, "s", Labels{}, c.in).Line; got != c.want {
			t.Errorf("%s: %q → %q, want %q", c.preset, c.in, got, c.want)
		}
	}
}

func TestHashMatchesAlloy(t *testing.T) {
	// Alloy's Sha2Hash "salt" is SHA-256 of salt + value (checked against Alloy v1.20)
	r := mask(PresetEmail, ModeHash)
	got := Apply([]Rule{r}, "salt1", Labels{}, "login by bob@example.com").Line
	if !strings.HasPrefix(got, "login by <email:2ef7d7fc") {
		t.Fatalf("%q", got)
	}
	sum := sha256.Sum256([]byte("salt1bob@example.com"))
	if want := "login by <email:" + hex.EncodeToString(sum[:])[:HashLen] + ">"; got != want {
		t.Fatalf("%q, want %q", got, want)
	}
	if !strings.Contains(Stages(r, "salt1"), `Sha2Hash \"salt1\" | trunc 12`) {
		t.Fatal(Stages(r, "salt1"))
	}
	// secrets are never hashed
	s := mask(PresetSecret, ModeHash)
	_ = s.Spec.Validate()
	if s.Spec.Mask.Mode != ModeRedact {
		t.Fatal("secret must be redacted")
	}
}

func TestCustomAndExtract(t *testing.T) {
	custom := Rule{Name: "kd", Spec: Spec{Action: ActionMask, Mask: &Mask{Preset: PresetCustom, Pattern: `KD-\d{6}`, Mode: ModeRedact}}}
	group := Rule{Name: "card", Spec: Spec{Action: ActionMask, Mask: &Mask{Preset: PresetCustom, Pattern: `card=\d{12}(\d{4})`, Mode: ModeRedact}}}
	rx := Rule{Name: "dur", Spec: Spec{Action: ActionExtract, Extract: &Extract{Format: FormatRegex, Pattern: `user=(?P<user>\S+) .*took (?<duration_ms>\d+)ms`}}}
	lf := Rule{Name: "lf", Spec: Spec{Action: ActionExtract, Extract: &Extract{Format: FormatLogfmt, Fields: []Field{{Name: "status"}, {Name: "path", Key: "req.path"}}}}}
	for _, r := range []*Rule{&custom, &group, &rx, &lf} {
		if err := r.Spec.Validate(); err != nil {
			t.Fatal(r.Name, err)
		}
	}
	// extraction runs after masking even if listed first: fields never contain masked data
	res := Apply([]Rule{rx, lf, custom, group, mask(PresetEmail, ModeRedact)}, "s", Labels{},
		`status=200 req.path="/a b" user=a@b.de customer KD-123456 card=123456789012 4321 took 42ms`)
	if res.Line != `status=200 req.path="/a b" user=<email> customer <masked> card=123456789012 4321 took 42ms` {
		t.Errorf("line %q", res.Line)
	}
	if res.Fields["user"] != "<email>" || res.Fields["duration_ms"] != "42" || res.Fields["status"] != "200" || res.Fields["path"] != "/a b" {
		t.Errorf("fields %v", res.Fields)
	}
	if got := Apply([]Rule{group}, "s", Labels{}, "card=1234567890124321").Line; got != "card=123456789012<masked>" {
		t.Errorf("only the group is masked: %q", got)
	}
	st := Stages(rx, "s")
	for _, want := range []string{`(?P<iwf_user>\\S+)`, `(?P<iwf_duration_ms>\\d+)`, `user = "iwf_user"`, `stage.structured_metadata`} {
		if !strings.Contains(st, want) {
			t.Errorf("regex stages miss %s:\n%s", want, st)
		}
	}
	if st := Stages(lf, "s"); !strings.Contains(st, `stage.logfmt {`) || !strings.Contains(st, `iwf_path = "req.path"`) {
		t.Error(st)
	}
	if st := Stages(custom, "s"); !strings.Contains(st, `expression = "(KD-\\d{6})"`) {
		t.Error(st)
	}
}

func TestScope(t *testing.T) {
	r := mask(PresetEmail, ModeRedact)
	r.Spec.Scope = Scope{Tenants: []string{"acme"}, Sources: []string{"journal", "file"}}
	line := "a@b.de"
	if Apply([]Rule{r}, "", Labels{Tenant: "acme", Source: "journal"}, line).Line != "<email>" ||
		Apply([]Rule{r}, "", Labels{Tenant: "other", Source: "journal"}, line).Line != line ||
		Apply([]Rule{r}, "", Labels{Tenant: "acme", Source: "syslog"}, line).Line != line {
		t.Error("scope not applied")
	}
	if s := Selector(r.Spec.Scope, true, true); s != `{tenant=~"^(?:acme)$", source=~"^(?:journal|file)$"}` {
		t.Error(s)
	}
	if s := Selector(Scope{Hosts: []string{"fw.01"}}, false, true); s != `{host=~"^(?:fw\\.01)$"}` {
		t.Error(s)
	}
	if s := Selector(Scope{Tenants: []string{"acme"}, Hosts: []string{"x"}}, false, false); s != "" {
		t.Error(s)
	}
}

func TestValidate(t *testing.T) {
	for field, s := range map[string]Spec{
		"action":          {Action: "drop"},
		"mask":            {Action: ActionMask},
		"mask.preset":     {Action: ActionMask, Mask: &Mask{Preset: "phone", Mode: ModeRedact}},
		"mask.mode":       {Action: ActionMask, Mask: &Mask{Preset: PresetEmail}},
		"mask.pattern":    {Action: ActionMask, Mask: &Mask{Preset: PresetCustom, Pattern: "a(", Mode: ModeRedact}},
		"scope.sources":   {Action: ActionMask, Mask: &Mask{Preset: PresetEmail, Mode: ModeRedact}, Scope: Scope{Sources: []string{"wazuh"}}},
		"scope":           {Action: ActionMask, Mask: &Mask{Preset: PresetEmail, Mode: ModeRedact}, Scope: Scope{Hosts: []string{"a b"}}},
		"extract.format":  {Action: ActionExtract, Extract: &Extract{Format: "json"}},
		"extract.pattern": {Action: ActionExtract, Extract: &Extract{Format: FormatRegex, Pattern: `(\d+)`}},
		"extract.fields":  {Action: ActionExtract, Extract: &Extract{Format: FormatLogfmt, Fields: []Field{{Name: "host"}}}},
	} {
		err := s.Validate()
		var fe *FieldError
		if !errors.As(err, &fe) || fe.Field != field {
			t.Errorf("%s: %v", field, err)
		}
	}
	empty := Spec{Action: ActionMask, Mask: &Mask{Preset: PresetCustom, Pattern: "x*", Mode: ModeRedact}}
	if err := empty.Validate(); err == nil {
		t.Error("a pattern matching empty text must be refused")
	}
}

func TestPackageRules(t *testing.T) {
	r := Rule{Spec: Spec{Action: ActionExtract, Scope: Scope{Sources: []string{"syslog"}}, Extract: &Extract{Format: FormatRegex, Pattern: `user '(?P<user>[^']+)'`}},
		Match: "logged in", Set: map[string]string{"event": "login"}, Level: "notice"}
	if err := CheckPackageRule(r); err != nil {
		t.Fatal(err)
	}
	res := Apply([]Rule{r}, "", Labels{Source: "syslog"}, "System: Console user 'apc' logged in from 10.0.0.5.")
	if res.Fields["user"] != "apc" || res.Fields["event"] != "login" {
		t.Fatalf("fields %v", res.Fields)
	}
	if res := Apply([]Rule{r}, "", Labels{Source: "syslog"}, "user 'apc' logged out"); len(res.Fields) != 0 {
		t.Fatalf("match must restrict the rule: %v", res.Fields)
	}
	for name, bad := range map[string]Rule{
		"empty":         {Spec: Spec{Action: ActionExtract}},
		"bad level":     {Spec: Spec{Action: ActionExtract}, Level: "loud"},
		"reserved":      {Spec: Spec{Action: ActionExtract}, Set: map[string]string{"host": "x"}},
		"template":      {Spec: Spec{Action: ActionExtract}, Set: map[string]string{"event": "{{ .Value }}"}},
		"bad match":     {Spec: Spec{Action: ActionExtract}, Match: "(", Level: "notice"},
		"group and set": {Spec: Spec{Action: ActionExtract, Extract: &Extract{Pattern: `(?P<event>\w+)`}}, Set: map[string]string{"event": "x"}},
	} {
		if CheckPackageRule(bad) == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
