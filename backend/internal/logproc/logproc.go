// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

// Package logproc holds log processing rules – masking of personal data and field extraction – and turns them
// into Grafana Alloy stages. The agents and collectors apply them before a log line leaves the system; Apply
// mirrors the same semantics in Go for the preview in the web UI.
package logproc

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Rule actions.
const (
	ActionMask    = "mask"
	ActionExtract = "extract"
)

// Mask presets; PresetCustom uses Mask.Pattern.
const (
	PresetEmail  = "email"
	PresetIPv4   = "ipv4"
	PresetIPv6   = "ipv6"
	PresetIBAN   = "iban"
	PresetSecret = "secret"
	PresetCustom = "custom"
)

// Mask modes: redact replaces the value with a placeholder, hash with a pseudonym (same value → same pseudonym).
const (
	ModeRedact = "redact"
	ModeHash   = "hash"
)

// Extraction formats. JSON lines need no rule: the log store splits them into fields itself (nested keys as a.b).
const (
	FormatLogfmt = "logfmt"
	FormatRegex  = "regex"
)

// Sources are the log sources the agents label their lines with.
var Sources = []string{"journal", "file", "eventlog", "container", "syslog"}

// Presets lists the mask presets (UI order).
var Presets = []string{PresetEmail, PresetIPv4, PresetIPv6, PresetIBAN, PresetSecret, PresetCustom}

// presetPatterns: each capture group is replaced. Go regexp syntax (RE2) is the same in Alloy.
var presetPatterns = map[string][]string{
	PresetEmail: {`([A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})`},
	PresetIPv4:  {`\b((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})\b`},
	// full form, or a compressed form with "::" (times like 12:30:45 do not match)
	PresetIPv6: {`\b((?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,6}:(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){0,5})?)`},
	PresetIBAN: {`\b([A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,3})?)\b`},
	PresetSecret: {
		`(?i)\b(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret)["']?\s*[=:]\s*["']?([^\s"'&,;]+)`,
		`(?i)\bbearer\s+([A-Za-z0-9._~+/-]+=*)`,
	},
}

// placeholder names per preset.
var presetLabel = map[string]string{PresetEmail: "email", PresetIPv4: "ip", PresetIPv6: "ip", PresetIBAN: "iban", PresetSecret: "secret", PresetCustom: "masked"}

// Scope restricts a rule; empty lists mean all.
type Scope struct {
	Tenants []string `json:"tenants,omitempty"`
	Hosts   []string `json:"hosts,omitempty"`
	Sources []string `json:"sources,omitempty"`
}

// Mask replaces personal or secret data in the log line.
type Mask struct {
	Preset  string `json:"preset"`
	Pattern string `json:"pattern,omitempty"` // PresetCustom only
	Mode    string `json:"mode"`
}

// Field maps an extracted value to a log field.
type Field struct {
	Name string `json:"name"` // field name in the log store
	Key  string `json:"key"`  // logfmt key (default: Name); unused for regex (named groups)
}

// Extract turns parts of the log line into fields that can be searched and filtered.
type Extract struct {
	Format  string  `json:"format"`
	Pattern string  `json:"pattern,omitempty"` // FormatRegex: named groups become fields
	Fields  []Field `json:"fields,omitempty"`  // logfmt
}

// Spec is what a rule does and where.
type Spec struct {
	Scope   Scope    `json:"scope"`
	Action  string   `json:"action"`
	Mask    *Mask    `json:"mask,omitempty"`
	Extract *Extract `json:"extract,omitempty"`
}

// FieldError is a validation error for one field of the spec.
type FieldError struct{ Field, Msg string }

func (e *FieldError) Error() string { return e.Field + ": " + e.Msg }

var (
	fieldName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)
	logfmtKey = regexp.MustCompile(`^[A-Za-z0-9_.\-]{1,64}$`)
	scopeName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	// fields the stack sets itself
	reservedFields = []string{"tenant", "host", "source", "level", "site", "os", "unit", "eventlog", "container", "filename", "source_ip", "msg", "message", "log", "time", "stream", "stream_id"}
	groupNames     = regexp.MustCompile(`\(\?P?<([A-Za-z_][A-Za-z0-9_]*)>`)
)

// Validate normalizes and checks a spec.
func (s *Spec) Validate() error {
	s.Scope.Tenants, s.Scope.Hosts, s.Scope.Sources = clean(s.Scope.Tenants), clean(s.Scope.Hosts), clean(s.Scope.Sources)
	for _, l := range [][]string{s.Scope.Tenants, s.Scope.Hosts} {
		for _, v := range l {
			if !scopeName.MatchString(v) {
				return &FieldError{"scope", "invalid name " + strconv.Quote(v)}
			}
		}
	}
	for _, v := range s.Scope.Sources {
		if !slices.Contains(Sources, v) {
			return &FieldError{"scope.sources", "unknown source " + strconv.Quote(v)}
		}
	}
	switch s.Action {
	case ActionMask:
		s.Extract = nil
		if s.Mask == nil {
			return &FieldError{"mask", "missing"}
		}
		m := s.Mask
		if !slices.Contains(Presets, m.Preset) {
			return &FieldError{"mask.preset", "invalid"}
		}
		if m.Mode != ModeRedact && m.Mode != ModeHash {
			return &FieldError{"mask.mode", "redact or hash"}
		}
		if m.Preset == PresetSecret {
			m.Mode = ModeRedact // a hashed password could be guessed
		}
		if m.Preset != PresetCustom {
			m.Pattern = ""
			return nil
		}
		m.Pattern = strings.TrimSpace(m.Pattern)
		if m.Pattern == "" || utf8.RuneCountInString(m.Pattern) > 500 {
			return &FieldError{"mask.pattern", "1-500 characters"}
		}
		re, err := regexp.Compile(m.Pattern)
		if err != nil {
			return &FieldError{"mask.pattern", err.Error()}
		}
		if re.MatchString("") {
			return &FieldError{"mask.pattern", "matches empty text"}
		}
	case ActionExtract:
		s.Mask = nil
		if s.Extract == nil {
			return &FieldError{"extract", "missing"}
		}
		e := s.Extract
		switch e.Format {
		case FormatRegex:
			e.Fields = nil
			e.Pattern = strings.TrimSpace(e.Pattern)
			if e.Pattern == "" || utf8.RuneCountInString(e.Pattern) > 500 {
				return &FieldError{"extract.pattern", "1-500 characters"}
			}
			re, err := regexp.Compile(e.Pattern)
			if err != nil {
				return &FieldError{"extract.pattern", err.Error()}
			}
			names := namedGroups(re)
			if len(names) == 0 {
				return &FieldError{"extract.pattern", "needs at least one named group (?P<name>…)"}
			}
			for _, n := range names {
				if err := checkFieldName(n); err != "" {
					return &FieldError{"extract.pattern", "group " + strconv.Quote(n) + ": " + err}
				}
			}
		case FormatLogfmt:
			e.Pattern = ""
			if len(e.Fields) == 0 || len(e.Fields) > 20 {
				return &FieldError{"extract.fields", "1-20 fields"}
			}
			seen := map[string]bool{}
			for i := range e.Fields {
				f := &e.Fields[i]
				f.Name, f.Key = strings.TrimSpace(f.Name), strings.TrimSpace(f.Key)
				if f.Key == "" {
					f.Key = f.Name
				}
				if err := checkFieldName(f.Name); err != "" {
					return &FieldError{"extract.fields", strconv.Quote(f.Name) + ": " + err}
				}
				if seen[f.Name] {
					return &FieldError{"extract.fields", strconv.Quote(f.Name) + " twice"}
				}
				seen[f.Name] = true
				if !logfmtKey.MatchString(f.Key) {
					return &FieldError{"extract.fields", "invalid key " + strconv.Quote(f.Key)}
				}
			}
		default:
			return &FieldError{"extract.format", "logfmt or regex"}
		}
	default:
		return &FieldError{"action", "mask or extract"}
	}
	return nil
}

func checkFieldName(n string) string {
	if !fieldName.MatchString(n) {
		return "lower-case letters, digits and _ (max. 40), starting with a letter"
	}
	if slices.Contains(reservedFields, n) {
		return "reserved"
	}
	return ""
}

func clean(in []string) []string {
	out := []string{}
	for _, v := range in {
		if v = strings.TrimSpace(v); v != "" && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

func namedGroups(re *regexp.Regexp) []string {
	var out []string
	for _, n := range re.SubexpNames() {
		if n != "" {
			out = append(out, n)
		}
	}
	return out
}

// patterns returns the regular expressions of a mask; a custom pattern without groups is masked as a whole.
func (m *Mask) patterns() []string {
	if m.Preset != PresetCustom {
		return presetPatterns[m.Preset]
	}
	if re, err := regexp.Compile(m.Pattern); err == nil && re.NumSubexp() == 0 {
		return []string{"(" + m.Pattern + ")"}
	}
	return []string{m.Pattern}
}

// HashLen is the length of pseudonyms (hex characters of SHA-256(salt + value)).
const HashLen = 12

// replacement is the Alloy template that replaces each capture group.
func (m *Mask) replacement(salt string) string {
	label := presetLabel[m.Preset]
	if m.Mode == ModeHash {
		return fmt.Sprintf(`<%s:{{ .Value | Sha2Hash %s | trunc %d }}>`, label, strconv.Quote(salt), HashLen)
	}
	return "<" + label + ">"
}

// mask is the Go equivalent of the replacement.
func (m *Mask) mask(salt, value string) string {
	label := presetLabel[m.Preset]
	if m.Mode == ModeHash {
		sum := sha256.Sum256([]byte(salt + value))
		return "<" + label + ":" + hex.EncodeToString(sum[:])[:HashLen] + ">"
	}
	return "<" + label + ">"
}

// Rule is a stored rule (only its spec matters for processing).
type Rule struct {
	Name string
	Spec Spec

	// Set by extension packages only (not part of the stored spec):
	// Match restricts the rule to lines matching this regular expression,
	// Set adds fixed fields (e.g. event=login_failed), Level replaces the level label.
	Match string
	Set   map[string]string
	Level string
	// SourceIPs are sender addresses the rule also applies to when the line's host is
	// another name (two packages for one device: the address maps to only one name).
	SourceIPs []string
}

// SourceSelector is the selector for lines from r.SourceIPs whose host is not one of the
// scope's hosts (those are matched by Selector already); "" if the rule has no addresses.
func SourceSelector(r Rule, withTenant bool) string {
	if len(r.SourceIPs) == 0 {
		return ""
	}
	sc := r.Spec.Scope
	alt := func(vals []string) string {
		q := make([]string, len(vals))
		for i, v := range vals {
			q[i] = regexp.QuoteMeta(v)
		}
		return strconv.Quote("^(?:" + strings.Join(q, "|") + ")$")
	}
	m := []string{"source_ip=~" + alt(r.SourceIPs)}
	if len(sc.Hosts) > 0 {
		m = append(m, "host!~"+alt(sc.Hosts))
	}
	if withTenant && len(sc.Tenants) > 0 {
		m = append(m, "tenant=~"+alt(sc.Tenants))
	}
	if len(sc.Sources) > 0 {
		m = append(m, "source=~"+alt(sc.Sources))
	}
	return "{" + strings.Join(m, ", ") + "}" + LineFilter(r)
}

// Levels are the values of the level label of syslog lines (syslog severities).
var Levels = []string{"emergency", "alert", "critical", "error", "warning", "notice", "informational", "debug"}

var setValue = regexp.MustCompile(`^[A-Za-z0-9_.:/ -]{1,100}$`)

// CheckPackageRule validates the parts of a rule that extension packages define.
func CheckPackageRule(r Rule) error {
	if r.Match != "" {
		if _, err := regexp.Compile(r.Match); err != nil {
			return &FieldError{"match", err.Error()}
		}
	}
	for k, v := range r.Set {
		if err := checkFieldName(k); err != "" {
			return &FieldError{"fields." + k, err}
		}
		if !setValue.MatchString(v) {
			return &FieldError{"fields." + k, "1-100 letters, digits, space and _.:/-"}
		}
	}
	if r.Level != "" && !slices.Contains(Levels, r.Level) {
		return &FieldError{"level", "one of " + strings.Join(Levels, ", ")}
	}
	if e := r.Spec.Extract; e != nil {
		spec := Spec{Action: ActionExtract, Extract: &Extract{Format: FormatRegex, Pattern: e.Pattern}}
		if err := spec.Validate(); err != nil {
			return err
		}
		for _, n := range namedGroups(regexp.MustCompile(spec.Extract.Pattern)) {
			if _, ok := r.Set[n]; ok {
				return &FieldError{"fields." + n, "also a group of the pattern"}
			}
		}
	} else if len(r.Set) == 0 && r.Level == "" {
		return &FieldError{"pattern", "a pattern, fields or a level is required"}
	}
	return nil
}

// Order puts masks before extractions (fields are taken from the masked line); otherwise stable.
func Order(rules []Rule) []Rule {
	out := slices.Clone(rules)
	slices.SortStableFunc(out, func(a, b Rule) int {
		return rank(a.Spec.Action) - rank(b.Spec.Action)
	})
	return out
}

func rank(action string) int {
	if action == ActionMask {
		return 0
	}
	return 1
}

// Labels are the labels a log line carries while it is processed by an agent.
type Labels struct{ Tenant, Host, Source string }

// Matches reports whether a rule applies to a line with these labels.
func (s Scope) Matches(l Labels) bool {
	in := func(list []string, v string) bool { return len(list) == 0 || slices.Contains(list, v) }
	return in(s.Tenants, l.Tenant) && in(s.Hosts, l.Host) && in(s.Sources, l.Source)
}

// Result is a processed line.
type Result struct {
	Line   string            `json:"line"`
	Fields map[string]string `json:"fields"`
}

// Apply processes a line like the agents do (for the preview).
func Apply(rules []Rule, salt string, l Labels, line string) Result {
	res := Result{Line: line, Fields: map[string]string{}}
	for _, r := range Order(rules) {
		s := r.Spec
		if !s.Scope.Matches(l) {
			continue
		}
		switch {
		case s.Action == ActionMask && s.Mask != nil:
			for _, p := range s.Mask.patterns() {
				re, err := regexp.Compile(p)
				if err != nil {
					continue
				}
				res.Line = replaceGroups(re, res.Line, func(v string) string { return s.Mask.mask(salt, v) })
			}
		case s.Action == ActionExtract:
			skip := false
			for _, f := range []string{r.Match, packagePattern(r)} {
				if f != "" {
					if re, err := regexp.Compile(f); err != nil || !re.MatchString(res.Line) {
						skip = true
					}
				}
			}
			if skip {
				continue
			}
			if s.Extract != nil {
				for k, v := range extract(s.Extract, res.Line) {
					res.Fields[k] = v
				}
			}
			for k, v := range r.Set {
				res.Fields[k] = v
			}
		}
	}
	return res
}

// replaceGroups replaces every capture group of every match (Alloy's stage.replace).
func replaceGroups(re *regexp.Regexp, s string, f func(string) string) string {
	var b strings.Builder
	last := 0
	for _, m := range re.FindAllStringSubmatchIndex(s, -1) {
		for g := 2; g+1 < len(m); g += 2 {
			if m[g] < 0 || m[g] < last {
				continue
			}
			b.WriteString(s[last:m[g]])
			b.WriteString(f(s[m[g]:m[g+1]]))
			last = m[g+1]
		}
	}
	b.WriteString(s[last:])
	return b.String()
}

func extract(e *Extract, line string) map[string]string {
	out := map[string]string{}
	switch e.Format {
	case FormatRegex:
		re, err := regexp.Compile(e.Pattern)
		if err != nil {
			return out
		}
		m := re.FindStringSubmatch(line)
		if m == nil {
			return out
		}
		for i, n := range re.SubexpNames() {
			if n != "" && m[i] != "" {
				out[n] = m[i]
			}
		}
	case FormatLogfmt:
		kv := parseLogfmt(line)
		for _, f := range e.Fields {
			if v, ok := kv[f.Key]; ok && v != "" {
				out[f.Name] = v
			}
		}
	}
	return out
}

// parseLogfmt reads key=value pairs (values optionally double-quoted).
func parseLogfmt(s string) map[string]string {
	out := map[string]string{}
	for i := 0; i < len(s); {
		for i < len(s) && s[i] == ' ' {
			i++
		}
		start := i
		for i < len(s) && s[i] != '=' && s[i] != ' ' {
			i++
		}
		key := s[start:i]
		if i >= len(s) || s[i] != '=' {
			continue
		}
		i++
		var val string
		if i < len(s) && s[i] == '"' {
			i++
			var b strings.Builder
			for i < len(s) && s[i] != '"' {
				if s[i] == '\\' && i+1 < len(s) {
					i++
				}
				b.WriteByte(s[i])
				i++
			}
			i++
			val = b.String()
		} else {
			vs := i
			for i < len(s) && s[i] != ' ' {
				i++
			}
			val = s[vs:i]
		}
		if key != "" {
			out[key] = val
		}
	}
	return out
}

// Selector builds the stream selector of a scope for the labels the agent knows at processing time
// ("" = no restriction). tenant and host are only matched where the lines carry them.
func Selector(s Scope, withTenant, withHost bool) string {
	var m []string
	alt := func(label string, vals []string) {
		q := make([]string, len(vals))
		for i, v := range vals {
			q[i] = regexp.QuoteMeta(v)
		}
		m = append(m, fmt.Sprintf(`%s=~%s`, label, strconv.Quote("^(?:"+strings.Join(q, "|")+")$")))
	}
	if withTenant && len(s.Tenants) > 0 {
		alt("tenant", s.Tenants)
	}
	if withHost && len(s.Hosts) > 0 {
		alt("host", s.Hosts)
	}
	if len(s.Sources) > 0 {
		alt("source", s.Sources)
	}
	if len(m) == 0 {
		return ""
	}
	return "{" + strings.Join(m, ", ") + "}"
}

// Stages returns the Alloy stages of one rule (without scope).
func Stages(r Rule, salt string) string {
	var b strings.Builder
	q := strconv.Quote
	s := r.Spec
	switch {
	case s.Action == ActionMask && s.Mask != nil:
		for _, p := range s.Mask.patterns() {
			fmt.Fprintf(&b, "  stage.replace {\n    expression = %s\n    replace    = %s\n  }\n", q(p), q(s.Mask.replacement(salt)))
		}
	case s.Action == ActionExtract:
		var meta []string
		e := s.Extract
		if e == nil {
			e = &Extract{} // package rule with fixed fields or a level only
		}
		switch e.Format {
		case FormatRegex:
			// prefix the group names so they cannot clash with values other stages extracted
			expr := groupNames.ReplaceAllString(e.Pattern, "(?P<iwf_$1>")
			fmt.Fprintf(&b, "  stage.regex {\n    expression = %s\n  }\n", q(expr))
			re, _ := regexp.Compile(e.Pattern)
			for _, n := range namedGroups(re) {
				meta = append(meta, fmt.Sprintf("%s = %s", n, q("iwf_"+n)))
			}
		case FormatLogfmt:
			var exprs []string
			for _, f := range e.Fields {
				exprs = append(exprs, fmt.Sprintf("%s = %s", "iwf_"+f.Name, q(f.Key)))
				meta = append(meta, fmt.Sprintf("%s = %s", f.Name, q("iwf_"+f.Name)))
			}
			fmt.Fprintf(&b, "  stage.logfmt {\n    mapping = {%s}\n  }\n", strings.Join(exprs, ", "))
		}
		for _, k := range sortedKeys(r.Set) {
			fmt.Fprintf(&b, "  stage.template {\n    source   = %s\n    template = %s\n  }\n", q("iwf_"+k), q(r.Set[k]))
			meta = append(meta, fmt.Sprintf("%s = %s", k, q("iwf_"+k)))
		}
		if len(meta) > 0 {
			fmt.Fprintf(&b, "  stage.structured_metadata {\n    values = {%s}\n  }\n", strings.Join(meta, ", "))
		}
		if r.Level != "" {
			fmt.Fprintf(&b, "  stage.static_labels {\n    values = {level = %s}\n  }\n", q(r.Level))
		}
	}
	return b.String()
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// LineFilter is the LogQL line filter of a package rule ("" = none): Match and, when the rule
// sets fixed fields or a level, its pattern – both only apply to lines the pattern matches.
func LineFilter(r Rule) string {
	var f string
	if r.Match != "" {
		f += " |~ " + strconv.Quote(r.Match)
	}
	if p := packagePattern(r); p != "" {
		f += " |~ " + strconv.Quote(p)
	}
	return f
}

// packagePattern is the pattern a package rule with fixed fields or a level requires.
func packagePattern(r Rule) string {
	if (len(r.Set) == 0 && r.Level == "") || r.Spec.Extract == nil || r.Spec.Extract.Format != FormatRegex {
		return ""
	}
	return r.Spec.Extract.Pattern
}
