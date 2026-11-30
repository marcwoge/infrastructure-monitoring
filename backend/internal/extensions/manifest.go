// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

// Package extensions implements Ironwatch extension packages: declarative YAML/JSON
// manifests that add monitored devices and services (polled by a built-in request
// engine), views (facts, charts, dashboards) and alert rules – without running any
// code from the package and without an extra container per package.
package extensions

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"ironwatch/internal/logproc"
)

// FormatVersion is the manifest format this Ironwatch understands (field "ironwatch").
const FormatVersion = 1

// MaxManifestSize limits uploaded packages.
const MaxManifestSize = 256 << 10

// Text is a translated string: {"en": "...", "de": "..."}. A plain string is accepted as English.
type Text map[string]string

func (t *Text) UnmarshalJSON(b []byte) error {
	var s string
	if json.Unmarshal(b, &s) == nil {
		*t = Text{"en": s}
		return nil
	}
	var m map[string]string
	if err := json.Unmarshal(b, &m); err != nil {
		return fmt.Errorf("expected a string or a map of language → text")
	}
	*t = m
	return nil
}

// Get returns the text in lang, falling back to English and then any language.
func (t Text) Get(lang string) string {
	if v := t[lang]; v != "" {
		return v
	}
	if v := t["en"]; v != "" {
		return v
	}
	for _, v := range t {
		return v
	}
	return ""
}

// Manifest describes one extension package.
type Manifest struct {
	Ironwatch   int         `json:"ironwatch"`
	ID          string      `json:"id"`
	Version     string      `json:"version"`
	Name        Text        `json:"name"`
	Description Text        `json:"description,omitempty"`
	Author      string      `json:"author,omitempty"`
	License     string      `json:"license,omitempty"`
	Homepage    string      `json:"homepage,omitempty"`
	Category    string      `json:"category,omitempty"`
	Icon        string      `json:"icon,omitempty"` // inline SVG
	Device      *Device     `json:"device,omitempty"`
	Dashboards  []Dashboard `json:"dashboards,omitempty"`
}

// Device turns each configured instance into a monitored object (a "system" in Ironwatch).
type Device struct {
	// Class decides how instances appear: "network" (network device, covered by the
	// "device not responding" rule) or "service" (application or cloud service).
	Class    string    `json:"class"`
	Settings []Setting `json:"settings,omitempty"`
	Collect  Collect   `json:"collect"`
	Views    Views     `json:"views,omitempty"`
	Alerts   []Alert   `json:"alerts,omitempty"`
	// Syslog interprets the syslog lines the instances send to a collector.
	Syslog []SyslogRule `json:"syslog,omitempty"`
	// Inventory names vendor, product, model and firmware version of the instances (see Inventory).
	Inventory []Inventory `json:"inventory,omitempty"`
}

// SyslogRule turns syslog lines of the package's devices into searchable fields. The site
// collectors (and the central collector) apply it to lines whose host is an instance of the
// package: the instance name, or – for network devices with an IP address – the sender address.
type SyslogRule struct {
	ID      string            `json:"id"`
	Match   string            `json:"match,omitempty"`   // regex: only lines that match
	Pattern string            `json:"pattern,omitempty"` // regex: named groups become fields
	Fields  map[string]string `json:"fields,omitempty"`  // fixed fields, e.g. event: login_failed
	Level   string            `json:"level,omitempty"`   // replaces the level, e.g. warning
}

// Setting is one field of the instance form.
type Setting struct {
	Key      string   `json:"key"`
	Type     string   `json:"type"` // text, password, number, bool, select
	Label    Text     `json:"label"`
	Help     Text     `json:"help,omitempty"`
	Default  string   `json:"default,omitempty"`
	Required bool     `json:"required,omitempty"`
	Options  []string `json:"options,omitempty"`
	// ShowIf shows the field only while other settings have one of the given values,
	// e.g. {"snmp_version": "3"} or {"auth": "basic|digest"}.
	ShowIf map[string]string `json:"showIf,omitempty"`
}

// Visible reports whether the field applies with the given values (see ShowIf).
func (s Setting) Visible(v map[string]string) bool {
	for k, want := range s.ShowIf {
		ok := false
		for _, w := range strings.Split(want, "|") {
			if v[k] == w {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// Collect is how data is fetched for one instance.
type Collect struct {
	Interval Duration `json:"interval,omitempty"`
	Timeout  Duration `json:"timeout,omitempty"`
	// Login signs in once per poll before the requests (e.g. an OAuth2 password grant);
	// requests with auth type "login" send the token it returns.
	Login    *Login    `json:"login,omitempty"`
	Requests []Request `json:"requests"`
}

// Login is a sign-in request whose JSON answer carries a session token. The token lives only
// for one poll: it is sent as "Authorization: Bearer <token>" by requests with auth type
// "login" and, if Logout is set, ended there after the last request.
type Login struct {
	Method   string            `json:"method,omitempty"` // default POST
	URL      string            `json:"url"`
	Headers  map[string]string `json:"headers,omitempty"`
	Body     string            `json:"body,omitempty"`
	Insecure Flag              `json:"insecureTLS,omitempty"`
	// Token is the path of the token in the JSON answer (default access_token).
	Token string `json:"token,omitempty"`
	// Logout is the URL of a request (with the token and the login headers) that ends
	// the session, so servers do not keep one session per poll until it expires.
	Logout string `json:"logout,omitempty"`
	// LogoutMethod is POST (default) or DELETE.
	LogoutMethod string `json:"logoutMethod,omitempty"`
	// Header is the request header that carries the token, e.g. "Guacamole-Token" (default
	// "Authorization: Bearer <token>").
	Header string `json:"header,omitempty"`
}

// request is the login as a request (format json, no auth of its own).
func (l *Login) request() *Request {
	return &Request{ID: "login", Method: l.Method, URL: l.URL, Headers: l.Headers, Body: l.Body, Insecure: l.Insecure, Format: "json"}
}

// logoutRequest ends the session (nil without Logout).
func (l *Login) logoutRequest() *Request {
	if l.Logout == "" {
		return nil
	}
	method := l.LogoutMethod
	if method == "" {
		method = "POST"
	}
	return &Request{ID: "logout", Method: method, URL: l.Logout, Headers: l.Headers, Insecure: l.Insecure, Auth: &Auth{Type: "login"}, Format: "json"}
}

// httpRequests are all HTTP requests a poll may send: login, the requests and logout.
func (c *Collect) httpRequests() []*Request {
	var out []*Request
	if c.Login != nil {
		out = append(out, c.Login.request())
	}
	for i := range c.Requests {
		out = append(out, &c.Requests[i])
	}
	if c.Login != nil {
		if lo := c.Login.logoutRequest(); lo != nil {
			out = append(out, lo)
		}
	}
	return out
}

// Request is one HTTP request (or SNMP query) and the metrics extracted from its response.
type Request struct {
	ID      string            `json:"id"`
	Method  string            `json:"method,omitempty"`
	URL     string            `json:"url,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
	Auth    *Auth             `json:"auth,omitempty"`
	Format  string            `json:"format"` // json, xml, text, prometheus, snmp, nut, modbus, bacnet, mqtt
	// SNMP queries an SNMP agent instead of an HTTP request (format "snmp").
	SNMP *SNMP `json:"snmp,omitempty"`
	// NUT reads the variables of a UPS from a Network UPS Tools server (format "nut").
	NUT *NUT `json:"nut,omitempty"`
	// Modbus reads registers of a Modbus TCP device, read-only (format "modbus").
	Modbus *Modbus `json:"modbus,omitempty"`
	// BACnet reads properties of a BACnet/IP device, read-only (format "bacnet").
	BACnet *BACnet `json:"bacnet,omitempty"`
	// MQTT subscribes to topics of an MQTT broker, subscribe-only (format "mqtt").
	MQTT     *MQTT `json:"mqtt,omitempty"`
	Optional bool  `json:"optional,omitempty"`
	// Insecure skips TLS certificate checks: "true" or a setting such as "{{skip_tls_verify}}".
	Insecure Flag     `json:"insecureTLS,omitempty"`
	Metrics  []Metric `json:"metrics,omitempty"`
	// Prometheus format only: keep metrics whose name matches (regex, default all) and prefix them.
	Include string `json:"include,omitempty"`
	Prefix  string `json:"prefix,omitempty"`
	// Follow (format json) reads the documents the answer links to instead of the answer itself:
	// each entry is a path to a link or a list of links (OData {"@odata.id": "/path"}, as in
	// Redfish), followed one step after the other; the metrics apply to the documents of the
	// last step. Links must be paths on the same instance (see followLinks).
	Follow []string `json:"follow,omitempty"`
}

// Auth for a request; username/password/token are templates.
type Auth struct {
	Type     string `json:"type"` // basic, digest, bearer, login (token of collect.login)
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	Token    string `json:"token,omitempty"`
}

// Metric extracts one series (or one per element with "each") from a response.
type Metric struct {
	Name   string             `json:"name"`
	Help   string             `json:"help,omitempty"`
	Each   string             `json:"each,omitempty"`  // path to a list/object: one series per element
	Value  string             `json:"value,omitempty"` // path (json/xml) – empty with "const"
	Regex  string             `json:"regex,omitempty"` // text format: named group "value" (and label groups)
	Const  *float64           `json:"const,omitempty"` // fixed value, e.g. 1 for info metrics
	Map    map[string]float64 `json:"map,omitempty"`   // string → number; key "*" = all other values
	Scale  float64            `json:"scale,omitempty"` // multiply (e.g. 1000 for kbit → bit)
	Labels map[string]string  `json:"labels,omitempty"`
	// Timestamp reads the value as a date or date and time (2026-12-31, 2026-12-31 14:00:00,
	// RFC 3339; UTC without a zone) and stores it as Unix time in seconds. An empty or null
	// date gives no sample and no warning.
	Timestamp bool `json:"timestamp,omitempty"`
	// Optional: a missing value field gives no sample and no warning (APIs that leave out empty
	// fields instead of sending null, fields only newer versions have). Without it a missing
	// field is reported, so a mistyped path shows up in the test result.
	Optional bool `json:"optional,omitempty"`
	// SNMP only: OID of a single value, or of a table column (one sample per row).
	// Labels then name OIDs (scalar values or, with walk, columns of the same table)
	// or "index" for the row index.
	OID  string `json:"oid,omitempty"`
	Walk string `json:"walk,omitempty"`
}

// Views are shown on the detail page of each instance.
type Views struct {
	Facts  []Fact  `json:"facts,omitempty"`
	Charts []Chart `json:"charts,omitempty"`
}

// Fact is a key figure; the value is the query result or one of its labels.
type Fact struct {
	Label Text   `json:"label"`
	Query string `json:"query"`
	Field string `json:"field,omitempty"` // take this label instead of the value
	Unit  string `json:"unit,omitempty"`
}

// Chart is a time-series diagram.
type Chart struct {
	ID     string        `json:"id"`
	Title  Text          `json:"title"`
	Unit   string        `json:"unit,omitempty"` // %, bps, bytes, s, count or free text
	Series []ChartSeries `json:"series"`
}

type ChartSeries struct {
	Name  Text   `json:"name,omitempty"`
	Query string `json:"query"`
	// Label names one series per value of this label (e.g. one line per interface).
	Label string `json:"label,omitempty"`
}

// Alert is an alert rule shipped with the extension.
type Alert struct {
	ID        string   `json:"id"`
	Name      Text     `json:"name"`
	Message   Text     `json:"message,omitempty"` // {host}, {subject}, {value}
	Query     string   `json:"query"`
	Subject   string   `json:"subject,omitempty"` // label used as alert subject
	Condition string   `json:"condition"`         // above, below
	Threshold float64  `json:"threshold"`
	Unit      string   `json:"unit,omitempty"`
	Severity  string   `json:"severity,omitempty"`
	For       Duration `json:"for,omitempty"`
	Disabled  bool     `json:"disabled,omitempty"`
}

// Dashboard is a page in the "Dashboards" menu.
type Dashboard struct {
	ID     string  `json:"id"`
	Title  Text    `json:"title"`
	Panels []Panel `json:"panels"`
}

// Panel of a dashboard: "chart" (series over time), "stat" (one number) or "table"
// (one row per series, label columns plus value).
type Panel struct {
	Title   Text          `json:"title"`
	Type    string        `json:"type"`
	Unit    string        `json:"unit,omitempty"`
	Width   int           `json:"width,omitempty"` // 1 or 2 grid columns
	Series  []ChartSeries `json:"series,omitempty"`
	Query   string        `json:"query,omitempty"`   // stat, table
	Columns []Column      `json:"columns,omitempty"` // table
}

type Column struct {
	Label Text   `json:"label"`
	Field string `json:"field"` // label name, or "value"
	Map   Text   `json:"map,omitempty"`
}

// Duration accepts "30s", "2m" or seconds as a number.
type Duration time.Duration

func (d *Duration) UnmarshalJSON(b []byte) error {
	var n float64
	if json.Unmarshal(b, &n) == nil {
		*d = Duration(time.Duration(n * float64(time.Second)))
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("expected a duration like \"30s\"")
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(time.Duration(d).String()) }

var (
	idPattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)
	keyPattern    = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,62}$`)
	metricPattern = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,127}$`)
	headerName    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,63}$`)
	versionRegexp = regexp.MustCompile(`^[0-9]+(\.[0-9]+){0,2}([-+][0-9A-Za-z.-]+)?$`)
)

// forbiddenTokenHeaders cannot carry the login token (collect.login.header).
var forbiddenTokenHeaders = map[string]bool{"host": true, "content-length": true, "content-type": true, "transfer-encoding": true,
	"connection": true, "te": true, "upgrade": true, "trailer": true, "keep-alive": true, "proxy-authorization": true, "cookie": true}

// reservedLabels are set by Ironwatch and cannot be produced by an extension.
var reservedLabels = map[string]bool{"tenant": true, "site": true, "host": true, "os": true, "extension": true, "instance": true, "job": true, "__name__": true}

// Parse reads a YAML or JSON manifest and validates it.
func Parse(data []byte) (*Manifest, error) {
	if len(data) > MaxManifestSize {
		return nil, fmt.Errorf("package larger than %d KB", MaxManifestSize>>10)
	}
	var generic any
	if err := yaml.Unmarshal(data, &generic); err != nil {
		return nil, fmt.Errorf("invalid YAML/JSON: %w", err)
	}
	normalized, err := json.Marshal(normalize(generic))
	if err != nil {
		return nil, fmt.Errorf("invalid content: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(normalized))
	dec.DisallowUnknownFields()
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("invalid manifest: %w", err)
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return &m, nil
}

// normalize converts YAML maps with non-string keys into JSON-compatible values.
func normalize(v any) any {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			x[k] = normalize(val)
		}
		return x
	case map[any]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[fmt.Sprint(k)] = normalize(val)
		}
		return out
	case []any:
		for i := range x {
			x[i] = normalize(x[i])
		}
		return x
	}
	return v
}

// Validate checks the manifest for errors an author can fix; messages name the field.
func (m *Manifest) Validate() error {
	var errs []string
	fail := func(format string, a ...any) { errs = append(errs, fmt.Sprintf(format, a...)) }

	if m.Ironwatch != FormatVersion {
		fail("ironwatch: format version must be %d", FormatVersion)
	}
	if !idPattern.MatchString(m.ID) {
		fail("id: 2-63 characters a-z, 0-9, -")
	}
	if !versionRegexp.MatchString(m.Version) {
		fail("version: e.g. 1.0.0")
	}
	if m.Name.Get("en") == "" {
		fail("name: required")
	}
	if m.Homepage != "" {
		if u, err := url.Parse(m.Homepage); err != nil || (u.Scheme != "https" && u.Scheme != "http") {
			fail("homepage: http(s) URL")
		}
	}
	if m.Icon != "" && (len(m.Icon) > 32<<10 || !strings.HasPrefix(strings.TrimSpace(m.Icon), "<svg")) {
		fail("icon: inline SVG up to 32 KB")
	}
	if m.Device == nil && len(m.Dashboards) == 0 {
		fail("the package must define a device and/or dashboards")
	}
	if d := m.Device; d != nil {
		if d.Class != "network" && d.Class != "service" {
			fail("device.class: network or service")
		}
		for i := range d.Collect.Requests {
			r := &d.Collect.Requests[i]
			if r.Format == "" && r.SNMP != nil {
				r.Format = "snmp"
			}
			if r.Format == "snmp" {
				if r.SNMP == nil {
					r.SNMP = &SNMP{}
				}
				r.SNMP.snmpDefaults()
			}
			if r.Format == "" && r.NUT != nil {
				r.Format = "nut"
			}
			if r.Format == "nut" {
				if r.NUT == nil {
					r.NUT = &NUT{}
				}
				r.NUT.nutDefaults()
			}
			if r.Format == "" && r.Modbus != nil {
				r.Format = "modbus"
			}
			if r.Format == "modbus" {
				if r.Modbus == nil {
					r.Modbus = &Modbus{}
				}
				r.Modbus.modbusDefaults()
			}
			if r.Format == "" && r.BACnet != nil {
				r.Format = "bacnet"
			}
			if r.Format == "bacnet" {
				if r.BACnet == nil {
					r.BACnet = &BACnet{}
				}
				r.BACnet.bacnetDefaults()
			}
			if r.Format == "" && r.MQTT != nil {
				r.Format = "mqtt"
			}
			if r.Format == "mqtt" {
				if r.MQTT == nil {
					r.MQTT = &MQTT{}
				}
				r.MQTT.mqttDefaults()
			}
		}
		addSNMPSettings(d)
		addNUTSettings(d)
		addModbusSettings(d)
		addBACnetSettings(d)
		addMQTTSettings(d)
		keys := map[string]bool{}
		for i, s := range d.Settings {
			p := fmt.Sprintf("device.settings[%d]", i)
			if !keyPattern.MatchString(s.Key) || keys[s.Key] || s.Key == "name" || s.Key == "site" {
				fail("%s.key: unique identifier (not name/site)", p)
			}
			keys[s.Key] = true
			switch s.Type {
			case "text", "password", "number", "bool":
			case "select":
				if len(s.Options) == 0 {
					fail("%s.options: required for select", p)
				}
			default:
				fail("%s.type: text, password, number, bool or select", p)
			}
			if s.Label.Get("en") == "" {
				fail("%s.label: required", p)
			}
		}
		for i, s := range d.Settings {
			for k := range s.ShowIf {
				if !keys[k] || k == s.Key {
					fail("device.settings[%d].showIf: %q is not another setting", i, k)
				}
			}
		}
		c := &d.Collect
		if c.Interval == 0 {
			c.Interval = Duration(time.Minute)
		}
		if c.Timeout == 0 {
			c.Timeout = Duration(10 * time.Second)
		}
		if time.Duration(c.Interval) < 10*time.Second || time.Duration(c.Interval) > time.Hour {
			fail("device.collect.interval: 10s to 1h")
		}
		if time.Duration(c.Timeout) <= 0 || c.Timeout > c.Interval {
			fail("device.collect.timeout: positive and not longer than the interval")
		}
		if len(c.Requests) == 0 || len(c.Requests) > 20 {
			fail("device.collect.requests: 1 to 20 requests")
		}
		metrics := 0
		ids := map[string]bool{}
		for i := range c.Requests {
			r := &c.Requests[i]
			p := fmt.Sprintf("device.collect.requests[%d]", i)
			if !keyPattern.MatchString(r.ID) || ids[r.ID] {
				fail("%s.id: unique identifier", p)
			}
			ids[r.ID] = true
			if r.Format == "snmp" {
				if r.URL != "" || r.Body != "" || r.Auth != nil || len(r.Headers) > 0 || r.Include != "" || r.Prefix != "" || len(r.Follow) > 0 {
					fail("%s: url, body, auth, headers, include, prefix and follow are not used with SNMP", p)
				}
				if len(r.Metrics) == 0 {
					fail("%s.metrics: at least one metric", p)
				}
				validateCredentials(d, r, p, fail)
				for j, mt := range r.Metrics {
					mp := fmt.Sprintf("%s.metrics[%d]", p, j)
					metrics++
					if !metricPattern.MatchString(mt.Name) || mt.Name == "up" {
						fail("%s.name: Prometheus metric name (not \"up\")", mp)
					}
					validateSNMPMetric(mt, fail, mp)
					for l := range mt.Labels {
						if !keyPattern.MatchString(l) || reservedLabels[l] {
							fail("%s.labels.%s: invalid or reserved label name", mp, l)
						}
					}
				}
				continue
			}
			if r.SNMP != nil {
				fail("%s.snmp: only with format snmp", p)
			}
			if r.Format == "nut" {
				if r.URL != "" || r.Method != "" || r.Body != "" || r.Auth != nil || len(r.Headers) > 0 || r.Insecure != "" || r.Include != "" || r.Prefix != "" || len(r.Follow) > 0 {
					fail("%s: url, method, body, auth, headers, insecureTLS, include, prefix and follow are not used with NUT", p)
				}
				if len(r.Metrics) == 0 {
					fail("%s.metrics: at least one metric", p)
				}
				validateCredentials(d, r, p, fail)
				for j, mt := range r.Metrics {
					mp := fmt.Sprintf("%s.metrics[%d]", p, j)
					metrics++
					if !metricPattern.MatchString(mt.Name) || mt.Name == "up" {
						fail("%s.name: Prometheus metric name (not \"up\")", mp)
					}
					validateNUTMetric(mt, fail, mp)
					if mt.Timestamp && (mt.Const != nil || len(mt.Map) > 0) {
						fail("%s.timestamp: not with const or map", mp)
					}
					for l := range mt.Labels {
						if !keyPattern.MatchString(l) || reservedLabels[l] {
							fail("%s.labels.%s: invalid or reserved label name", mp, l)
						}
					}
				}
				continue
			}
			if r.NUT != nil {
				fail("%s.nut: only with format nut", p)
			}
			if r.Format == "modbus" {
				if r.URL != "" || r.Method != "" || r.Body != "" || r.Auth != nil || len(r.Headers) > 0 || r.Insecure != "" || r.Include != "" || r.Prefix != "" {
					fail("%s: url, method, body, auth, headers, insecureTLS, include and prefix are not used with Modbus", p)
				}
				if len(r.Metrics) == 0 {
					fail("%s.metrics: at least one metric", p)
				}
				reads := validateModbus(r.Modbus, fail, p+".modbus")
				validateCredentials(d, r, p, fail)
				for j, mt := range r.Metrics {
					mp := fmt.Sprintf("%s.metrics[%d]", p, j)
					metrics++
					if !metricPattern.MatchString(mt.Name) || mt.Name == "up" {
						fail("%s.name: Prometheus metric name (not \"up\")", mp)
					}
					validateModbusMetric(mt, reads, fail, mp)
					if mt.Timestamp && (mt.Const != nil || len(mt.Map) > 0) {
						fail("%s.timestamp: not with const or map", mp)
					}
					for l := range mt.Labels {
						if !keyPattern.MatchString(l) || reservedLabels[l] {
							fail("%s.labels.%s: invalid or reserved label name", mp, l)
						}
					}
				}
				continue
			}
			if r.Modbus != nil {
				fail("%s.modbus: only with format modbus", p)
			}
			if r.Format == "bacnet" {
				if r.URL != "" || r.Method != "" || r.Body != "" || r.Auth != nil || len(r.Headers) > 0 || r.Insecure != "" || r.Include != "" || r.Prefix != "" || len(r.Follow) > 0 {
					fail("%s: url, method, body, auth, headers, insecureTLS, include, prefix and follow are not used with BACnet", p)
				}
				if len(r.Metrics) == 0 {
					fail("%s.metrics: at least one metric", p)
				}
				reads := validateBACnet(r.BACnet, fail, p+".bacnet")
				validateCredentials(d, r, p, fail)
				for j, mt := range r.Metrics {
					mp := fmt.Sprintf("%s.metrics[%d]", p, j)
					metrics++
					if !metricPattern.MatchString(mt.Name) || mt.Name == "up" {
						fail("%s.name: Prometheus metric name (not \"up\")", mp)
					}
					validateBACnetMetric(mt, reads, fail, mp)
					if mt.Timestamp && (mt.Const != nil || len(mt.Map) > 0) {
						fail("%s.timestamp: not with const or map", mp)
					}
					for l := range mt.Labels {
						if !keyPattern.MatchString(l) || reservedLabels[l] {
							fail("%s.labels.%s: invalid or reserved label name", mp, l)
						}
					}
				}
				continue
			}
			if r.BACnet != nil {
				fail("%s.bacnet: only with format bacnet", p)
			}
			if r.Format == "mqtt" {
				if r.URL != "" || r.Method != "" || r.Body != "" || r.Auth != nil || len(r.Headers) > 0 || r.Include != "" || r.Prefix != "" || len(r.Follow) > 0 {
					fail("%s: url, method, body, auth, headers, include, prefix and follow are not used with MQTT", p)
				}
				if len(r.Metrics) == 0 {
					fail("%s.metrics: at least one metric", p)
				}
				validateMQTT(r.MQTT, fail, p+".mqtt")
				validateCredentials(d, r, p, fail)
				for j, mt := range r.Metrics {
					mp := fmt.Sprintf("%s.metrics[%d]", p, j)
					metrics++
					if !metricPattern.MatchString(mt.Name) || mt.Name == "up" {
						fail("%s.name: Prometheus metric name (not \"up\")", mp)
					}
					validateMQTTMetric(mt, fail, mp)
					if mt.Timestamp && (mt.Const != nil || len(mt.Map) > 0) {
						fail("%s.timestamp: not with const or map", mp)
					}
					for l := range mt.Labels {
						if !keyPattern.MatchString(l) || reservedLabels[l] {
							fail("%s.labels.%s: invalid or reserved label name", mp, l)
						}
					}
				}
				continue
			}
			if r.MQTT != nil {
				fail("%s.mqtt: only with format mqtt", p)
			}
			if r.Method == "" {
				r.Method = "GET"
			}
			r.Method = strings.ToUpper(r.Method)
			if r.Method != "GET" && r.Method != "POST" && r.Method != "PUT" {
				fail("%s.method: GET, POST or PUT", p)
			}
			// either a fixed scheme or a setting holding the base URL ("{{url}}/api"); checked again at runtime
			if !strings.HasPrefix(r.URL, "http://") && !strings.HasPrefix(r.URL, "https://") && !strings.HasPrefix(r.URL, "{{") {
				fail("%s.url: must start with http://, https:// or a setting like {{url}}", p)
			}
			if len(r.Body) > 64<<10 {
				fail("%s.body: max 64 KB", p)
			}
			if a := r.Auth; a != nil && a.Type != "basic" && a.Type != "digest" && a.Type != "bearer" && a.Type != "login" {
				fail("%s.auth.type: basic, digest, bearer or login", p)
			}
			if a := r.Auth; a != nil && a.Type == "login" {
				if c.Login == nil {
					fail("%s.auth: type login needs device.collect.login", p)
				} else if !targetsInstance(d, r.URL) {
					fail("%s.url: the request sends the login token, so it must go to the instance's own address – a setting \"url\", \"address\" or \"host\" such as {{url}}/api", p)
				}
			}
			if c.Login != nil && (r.ID == "login" || r.ID == "logout") {
				fail("%s.id: login and logout are reserved with device.collect.login", p)
			}
			validateCredentials(d, r, p, fail)
			if len(r.Follow) > 0 {
				if r.Format != "json" {
					fail("%s.follow: only with format json", p)
				}
				if len(r.Follow) > maxFollowSteps {
					fail("%s.follow: at most %d steps", p, maxFollowSteps)
				}
				for j, f := range r.Follow {
					if strings.TrimSpace(f) == "" {
						fail("%s.follow[%d]: path to a link or a list of links", p, j)
					}
				}
			}
			switch r.Format {
			case "json", "xml", "text":
				if len(r.Metrics) == 0 {
					fail("%s.metrics: at least one metric", p)
				}
			case "prometheus":
				if r.Include != "" {
					if _, err := regexp.Compile(r.Include); err != nil {
						fail("%s.include: %v", p, err)
					}
				}
				if r.Prefix != "" && !metricPattern.MatchString(r.Prefix) {
					fail("%s.prefix: metric name characters", p)
				}
			default:
				fail("%s.format: json, xml, text, prometheus, snmp, nut, modbus, bacnet or mqtt", p)
			}
			for j, mt := range r.Metrics {
				mp := fmt.Sprintf("%s.metrics[%d]", p, j)
				metrics++
				if !metricPattern.MatchString(mt.Name) || mt.Name == "up" {
					fail("%s.name: Prometheus metric name (not \"up\")", mp)
				}
				if mt.OID != "" || mt.Walk != "" {
					fail("%s: oid and walk only with format snmp", mp)
				}
				switch {
				case r.Format == "text":
					re, err := regexp.Compile(mt.Regex)
					if err != nil || re.SubexpIndex("value") < 0 && mt.Const == nil {
						fail("%s.regex: regular expression with a named group (?P<value>…)", mp)
					}
				case mt.Value == "" && mt.Const == nil:
					fail("%s: value (path) or const required", mp)
				}
				if mt.Timestamp && (mt.Const != nil || len(mt.Map) > 0) {
					fail("%s.timestamp: not with const or map", mp)
				}
				for l := range mt.Labels {
					if !keyPattern.MatchString(l) || reservedLabels[l] {
						fail("%s.labels.%s: invalid or reserved label name", mp, l)
					}
				}
			}
		}
		if metrics > 300 {
			fail("device.collect: at most 300 metric definitions")
		}
		if l := c.Login; l != nil {
			validateLogin(d, l, fail)
		}
		for i, f := range d.Views.Facts {
			if f.Label.Get("en") == "" || f.Query == "" {
				fail("device.views.facts[%d]: label and query required", i)
			}
		}
		chartIDs := map[string]bool{}
		for i, ch := range d.Views.Charts {
			if !keyPattern.MatchString(ch.ID) || chartIDs[ch.ID] || ch.Title.Get("en") == "" || len(ch.Series) == 0 {
				fail("device.views.charts[%d]: unique id, title and at least one series", i)
			}
			chartIDs[ch.ID] = true
			for j, s := range ch.Series {
				if s.Query == "" {
					fail("device.views.charts[%d].series[%d].query: required", i, j)
				}
			}
		}
		if len(d.Syslog) > 50 {
			fail("device.syslog: at most 50 rules")
		}
		syslogIDs := map[string]bool{}
		for i, sr := range d.Syslog {
			p := fmt.Sprintf("device.syslog[%d]", i)
			if !keyPattern.MatchString(sr.ID) || syslogIDs[sr.ID] {
				fail("%s.id: unique identifier", p)
			}
			syslogIDs[sr.ID] = true
			if err := logproc.CheckPackageRule(sr.rule()); err != nil {
				fail("%s.%v", p, err)
			}
		}
		validateInventory(d, fail)
		alertIDs := map[string]bool{}
		for i := range d.Alerts {
			a := &d.Alerts[i]
			p := fmt.Sprintf("device.alerts[%d]", i)
			if !keyPattern.MatchString(a.ID) || alertIDs[a.ID] {
				fail("%s.id: unique identifier", p)
			}
			alertIDs[a.ID] = true
			if a.Name.Get("en") == "" || a.Query == "" {
				fail("%s: name and query required", p)
			}
			if a.Condition != "above" && a.Condition != "below" {
				fail("%s.condition: above or below", p)
			}
			if a.Severity == "" {
				a.Severity = "warning"
			}
			if a.Severity != "info" && a.Severity != "warning" && a.Severity != "critical" {
				fail("%s.severity: info, warning or critical", p)
			}
			if time.Duration(a.For) < 0 || time.Duration(a.For) > 24*time.Hour {
				fail("%s.for: 0 to 24h", p)
			}
		}
	}
	dashIDs := map[string]bool{}
	for i, db := range m.Dashboards {
		p := fmt.Sprintf("dashboards[%d]", i)
		if !keyPattern.MatchString(db.ID) || dashIDs[db.ID] || db.Title.Get("en") == "" || len(db.Panels) == 0 {
			fail("%s: unique id, title and at least one panel", p)
		}
		dashIDs[db.ID] = true
		for j, pn := range db.Panels {
			pp := fmt.Sprintf("%s.panels[%d]", p, j)
			switch pn.Type {
			case "chart":
				if len(pn.Series) == 0 {
					fail("%s.series: required for charts", pp)
				}
			case "stat", "table":
				if pn.Query == "" {
					fail("%s.query: required", pp)
				}
			default:
				fail("%s.type: chart, stat or table", pp)
			}
		}
	}
	if len(errs) > 0 {
		return &ValidationError{Problems: errs}
	}
	return nil
}

// validateLogin checks device.collect.login and sets its defaults.
func validateLogin(d *Device, l *Login, fail func(string, ...any)) {
	const p = "device.collect.login"
	if l.Method == "" {
		l.Method = "POST"
	}
	l.Method = strings.ToUpper(l.Method)
	if l.Method != "GET" && l.Method != "POST" && l.Method != "PUT" {
		fail("%s.method: GET, POST or PUT", p)
	}
	if l.Token == "" {
		l.Token = "access_token"
	}
	l.LogoutMethod = strings.ToUpper(l.LogoutMethod)
	if l.LogoutMethod != "" && l.LogoutMethod != "POST" && l.LogoutMethod != "DELETE" {
		fail("%s.logoutMethod: POST or DELETE", p)
	}
	if l.LogoutMethod != "" && l.Logout == "" {
		fail("%s.logoutMethod: only with logout", p)
	}
	if l.Header != "" && (!headerName.MatchString(l.Header) || forbiddenTokenHeaders[strings.ToLower(l.Header)]) {
		fail("%s.header: a request header name such as Guacamole-Token (not Host, Cookie or a hop-by-hop header)", p)
	}
	if len(l.Body) > 64<<10 {
		fail("%s.body: max 64 KB", p)
	}
	// login and logout are checked like requests; the token counts as a credential of the
	// instance, so the logout (like every request with auth login) must go to its address
	if !targetsInstance(d, l.URL) {
		fail("%s.url: must go to the instance's own address – a setting \"url\", \"address\" or \"host\" such as {{url}}/login", p)
	} else {
		validateCredentials(d, l.request(), p, fail)
	}
	if lo := l.logoutRequest(); lo != nil && !targetsInstance(d, lo.URL) {
		fail("%s.logout: must go to the instance's own address like the login", p)
	}
}

// ValidationError lists all problems of a manifest.
type ValidationError struct{ Problems []string }

func (e *ValidationError) Error() string { return strings.Join(e.Problems, "; ") }

// RuleKind is the alert rule kind of an extension alert.
func RuleKind(extID, alertID string) string { return "ext." + extID + "." + alertID }

// OSLabel is the "os" label of instances of this device class.
func (d *Device) OSLabel() string {
	if d.Class == "network" {
		return "network"
	}
	return "service"
}

// Flag is true/false or a template that expands to "true"/"false".
type Flag string

func (f *Flag) UnmarshalJSON(b []byte) error {
	var v bool
	if json.Unmarshal(b, &v) == nil {
		*f = Flag(strconv.FormatBool(v))
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("expected true, false or a setting like \"{{skip_tls_verify}}\"")
	}
	*f = Flag(s)
	return nil
}

// rule is the log processing rule of a syslog rule (without scope).
func (sr SyslogRule) rule() logproc.Rule {
	r := logproc.Rule{Spec: logproc.Spec{Action: logproc.ActionExtract}, Match: sr.Match, Set: sr.Fields, Level: sr.Level}
	if sr.Pattern != "" {
		r.Spec.Extract = &logproc.Extract{Format: logproc.FormatRegex, Pattern: sr.Pattern}
	}
	return r
}
