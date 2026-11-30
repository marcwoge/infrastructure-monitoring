// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gosnmp/gosnmp"
)

// SNMP is the agent a request queries (format "snmp"); all fields are templates.
// Unset fields refer to the standard settings (see snmpSettings), which are added
// to the instance form automatically when a package uses them.
type SNMP struct {
	Target       string `json:"target,omitempty"`       // host or host:port (default port 161)
	Version      string `json:"version,omitempty"`      // 1, 2c or 3
	Community    string `json:"community,omitempty"`    // v1/v2c, empty = "public"
	User         string `json:"user,omitempty"`         // v3
	AuthProtocol string `json:"authProtocol,omitempty"` // v3: MD5, SHA, SHA224, SHA256, SHA384, SHA512 or empty
	AuthPassword string `json:"authPassword,omitempty"`
	PrivProtocol string `json:"privProtocol,omitempty"` // v3: DES, AES, AES192, AES256, AES192C, AES256C or empty
	PrivPassword string `json:"privPassword,omitempty"`
	Context      string `json:"context,omitempty"` // v3 context name
}

// snmpDefaults fills unset fields with references to the standard settings.
func (s *SNMP) snmpDefaults() {
	def := func(f *string, v string) {
		if strings.TrimSpace(*f) == "" {
			*f = v
		}
	}
	def(&s.Target, "{{address}}")
	def(&s.Version, "{{snmp_version}}")
	def(&s.Community, "{{snmp_community}}")
	def(&s.User, "{{snmp_user}}")
	def(&s.AuthProtocol, "{{snmp_auth_protocol}}")
	def(&s.AuthPassword, "{{snmp_auth_password}}")
	def(&s.PrivProtocol, "{{snmp_priv_protocol}}")
	def(&s.PrivPassword, "{{snmp_priv_password}}")
	def(&s.Context, "{{snmp_context}}")
}

var (
	snmpAuthProtocols = map[string]gosnmp.SnmpV3AuthProtocol{
		"MD5": gosnmp.MD5, "SHA": gosnmp.SHA, "SHA224": gosnmp.SHA224, "SHA256": gosnmp.SHA256, "SHA384": gosnmp.SHA384, "SHA512": gosnmp.SHA512,
	}
	snmpPrivProtocols = map[string]gosnmp.SnmpV3PrivProtocol{
		"DES": gosnmp.DES, "AES": gosnmp.AES, "AES192": gosnmp.AES192, "AES256": gosnmp.AES256, "AES192C": gosnmp.AES192C, "AES256C": gosnmp.AES256C,
	}
	v3Only = Text{"en": "SNMPv3 only.", "de": "Nur für SNMPv3."}
)

// snmpSettings are the standard settings of SNMP packages. A package can define any of
// them itself (e.g. to change a default); missing ones that its requests use are added.
func snmpSettings() []Setting {
	return []Setting{
		{Key: "address", Type: "text", Required: true,
			Label: Text{"en": "Address", "de": "Adresse"},
			Help:  Text{"en": "Host name or IP address, optionally with port (default 161).", "de": "Hostname oder IP-Adresse, optional mit Port (Standard 161)."}},
		{Key: "snmp_version", Type: "select", Required: true, Default: "2c", Options: []string{"2c", "3", "1"},
			Label: Text{"en": "SNMP version", "de": "SNMP-Version"}},
		{Key: "snmp_community", Type: "password", Default: "public", ShowIf: map[string]string{"snmp_version": "1|2c"},
			Label: Text{"en": "Community", "de": "Community"},
			Help:  Text{"en": "Read community, \"public\" if left empty.", "de": "Lese-Community, leer = „public“."}},
		{Key: "snmp_user", Type: "text", ShowIf: map[string]string{"snmp_version": "3"},
			Label: Text{"en": "User", "de": "Benutzer"}, Help: v3Only},
		{Key: "snmp_auth_protocol", Type: "select", Default: "SHA", Options: []string{"SHA", "SHA256", "SHA512", "SHA224", "SHA384", "MD5"}, ShowIf: map[string]string{"snmp_version": "3"},
			Label: Text{"en": "Authentication protocol", "de": "Authentifizierungsprotokoll"}},
		{Key: "snmp_auth_password", Type: "password", ShowIf: map[string]string{"snmp_version": "3"},
			Label: Text{"en": "Authentication password", "de": "Authentifizierungspasswort"},
			Help:  Text{"en": "Empty = no authentication (noAuthNoPriv).", "de": "Leer = ohne Authentifizierung (noAuthNoPriv)."}},
		{Key: "snmp_priv_protocol", Type: "select", Default: "AES", Options: []string{"AES", "AES256", "AES192", "AES256C", "AES192C", "DES"}, ShowIf: map[string]string{"snmp_version": "3"},
			Label: Text{"en": "Privacy protocol", "de": "Verschlüsselungsprotokoll"}},
		{Key: "snmp_priv_password", Type: "password", ShowIf: map[string]string{"snmp_version": "3"},
			Label: Text{"en": "Privacy password", "de": "Verschlüsselungspasswort"},
			Help:  Text{"en": "Empty = no encryption (authNoPriv).", "de": "Leer = ohne Verschlüsselung (authNoPriv)."}},
		{Key: "snmp_context", Type: "text", ShowIf: map[string]string{"snmp_version": "3"},
			Label: Text{"en": "Context", "de": "Kontext"},
			Help:  Text{"en": "SNMPv3 context name, usually empty.", "de": "SNMPv3-Kontextname, meist leer."}},
	}
}

// addSNMPSettings adds the standard settings referenced by the SNMP requests and not defined
// by the package, in front of the package's own settings.
func addSNMPSettings(d *Device) {
	used := map[string]bool{}
	for _, r := range d.Collect.Requests {
		if r.SNMP == nil {
			continue
		}
		s := r.SNMP
		fields := []string{s.Target, s.Version}
		// a fixed version needs only its own credentials
		switch ver := strings.TrimSpace(s.Version); {
		case placeholder.MatchString(ver):
			fields = append(fields, s.Community, s.User, s.AuthProtocol, s.AuthPassword, s.PrivProtocol, s.PrivPassword, s.Context)
		case ver == "3":
			fields = append(fields, s.User, s.AuthProtocol, s.AuthPassword, s.PrivProtocol, s.PrivPassword, s.Context)
		default:
			fields = append(fields, s.Community)
		}
		for _, t := range fields {
			for _, m := range placeholder.FindAllStringSubmatch(t, -1) {
				used[m[1]] = true
			}
		}
	}
	have := map[string]bool{}
	for _, s := range d.Settings {
		have[s.Key] = true
	}
	var add []Setting
	for _, s := range snmpSettings() {
		if used[s.Key] && !have[s.Key] {
			add = append(add, s)
		}
	}
	for i := range add {
		// without a version setting all fields of the fixed version apply
		for k := range add[i].ShowIf {
			if !have[k] && !used[k] {
				add[i].ShowIf = nil
			}
		}
	}
	if len(add) > 0 {
		d.Settings = append(add, d.Settings...)
	}
}

var oidPattern = regexp.MustCompile(`^\.?[0-9]+(\.[0-9]+){1,127}$`)

func normOID(o string) string { return strings.TrimPrefix(strings.TrimSpace(o), ".") }

// validateSNMPMetric checks one metric of an SNMP request.
func validateSNMPMetric(mt Metric, fail func(string, ...any), mp string) {
	switch {
	case (mt.OID == "") == (mt.Walk == ""):
		fail("%s: either oid (single value) or walk (table column) required", mp)
	case mt.OID != "" && !oidPattern.MatchString(mt.OID), mt.Walk != "" && !oidPattern.MatchString(mt.Walk):
		fail("%s: OID in numeric form, e.g. 1.3.6.1.2.1.1.3.0", mp)
	}
	if mt.Value != "" || mt.Each != "" || mt.Regex != "" {
		fail("%s: value, each and regex are not used with SNMP (use oid or walk)", mp)
	}
	for l, src := range mt.Labels {
		switch {
		case src == "index" && mt.Walk != "":
		case oidPattern.MatchString(src):
		default:
			fail("%s.labels.%s: OID (a table column with walk) or \"index\" (walk only)", mp, l)
		}
	}
}

// ---------- polling ----------

const (
	snmpMaxRows   = 10000
	snmpChunkOIDs = 40
)

var errNoAnswer = errors.New("no answer (check address, port, version, community or user and the device's SNMP access list)")

func runSNMP(ctx context.Context, d *Device, r *Request, v Values, dial DialFunc) ([]Sample, RequestResult) {
	rr := RequestResult{ID: r.ID}
	g, err := snmpConnect(ctx, r.SNMP, v, dial, func(host string) error { return checkCredentialTarget(d, r, v, host) })
	if err != nil {
		rr.Error = err.Error()
		return nil, rr
	}
	defer func() { _ = g.Conn.Close() }()
	samples, err := snmpExtract(ctx, g, r.Metrics)
	if err != nil {
		if len(samples) > 0 {
			rr.Warning = err.Error()
		} else {
			rr.Error = err.Error()
		}
	}
	return samples, rr
}

// allow (optional) checks the target host before credentials are sent to it.
func snmpConnect(ctx context.Context, s *SNMP, v Values, dial DialFunc, allow func(host string) error) (*gosnmp.GoSNMP, error) {
	if s == nil {
		s = &SNMP{}
		s.snmpDefaults()
	}
	target := strings.TrimSpace(Expand(s.Target, v))
	host, port := target, "161"
	if h, p, err := net.SplitHostPort(target); err == nil {
		host, port = h, p
	}
	host = strings.Trim(host, "[]")
	pn, err := strconv.Atoi(port)
	if host == "" || strings.ContainsAny(host, " /?#@") || err != nil || pn < 1 || pn > 65535 {
		return nil, fmt.Errorf("invalid SNMP target %q (host or host:port)", target)
	}
	if allow != nil {
		if err := allow(host); err != nil {
			return nil, err
		}
	}
	if dial != nil {
		// The guard checks (and resolves) the address; SNMP then uses exactly that IP,
		// so a name cannot resolve to another address afterwards.
		c, err := dial(ctx, "udp", net.JoinHostPort(host, port))
		if err != nil {
			return nil, err
		}
		if ua, ok := c.RemoteAddr().(*net.UDPAddr); ok {
			host = ua.IP.String()
		}
		_ = c.Close()
	}
	timeout := 5 * time.Second
	if dl, ok := ctx.Deadline(); ok {
		// first try and one retry well within the request's time budget
		if left := time.Until(dl) / 3; left < timeout {
			timeout = max(left, 200*time.Millisecond)
		}
	}
	g := &gosnmp.GoSNMP{
		Target: host, Port: uint16(pn), Transport: "udp", Context: ctx,
		Timeout: timeout, Retries: 1, MaxOids: snmpChunkOIDs, MaxRepetitions: 25,
	}
	switch ver := strings.ToLower(strings.TrimSpace(Expand(s.Version, v))); ver {
	case "1", "v1":
		g.Version = gosnmp.Version1
	case "", "2", "2c", "v2c":
		g.Version = gosnmp.Version2c
	case "3", "v3":
		g.Version = gosnmp.Version3
	default:
		return nil, fmt.Errorf("unknown SNMP version %q (1, 2c or 3)", ver)
	}
	if g.Version != gosnmp.Version3 {
		g.Community = Expand(s.Community, v)
		if g.Community == "" {
			g.Community = "public"
		}
	} else {
		usm := &gosnmp.UsmSecurityParameters{UserName: strings.TrimSpace(Expand(s.User, v))}
		if usm.UserName == "" {
			return nil, fmt.Errorf("SNMPv3 needs a user")
		}
		g.MsgFlags = gosnmp.NoAuthNoPriv
		if pw := Expand(s.AuthPassword, v); pw != "" {
			name := strings.ToUpper(strings.TrimSpace(Expand(s.AuthProtocol, v)))
			if name == "" {
				name = "SHA"
			}
			p, ok := snmpAuthProtocols[name]
			if !ok {
				return nil, fmt.Errorf("unknown SNMPv3 authentication protocol %q", name)
			}
			usm.AuthenticationProtocol, usm.AuthenticationPassphrase = p, pw
			g.MsgFlags = gosnmp.AuthNoPriv
			if pw := Expand(s.PrivPassword, v); pw != "" {
				name := strings.ToUpper(strings.TrimSpace(Expand(s.PrivProtocol, v)))
				if name == "" {
					name = "AES"
				}
				p, ok := snmpPrivProtocols[name]
				if !ok {
					return nil, fmt.Errorf("unknown SNMPv3 privacy protocol %q", name)
				}
				usm.PrivacyProtocol, usm.PrivacyPassphrase = p, pw
				g.MsgFlags = gosnmp.AuthPriv
			}
		}
		g.SecurityModel = gosnmp.UserSecurityModel
		g.SecurityParameters = usm
		g.ContextName = Expand(s.Context, v)
	}
	if err := g.Connect(); err != nil {
		return nil, fmt.Errorf("SNMP connection to %s: %w", net.JoinHostPort(host, port), snmpError(err))
	}
	return g, nil
}

// snmpError turns library errors into messages an administrator can act on.
func snmpError(err error) error {
	msg := err.Error()
	switch {
	case errors.Is(err, context.DeadlineExceeded) || strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline exceeded"):
		return errNoAnswer
	case strings.Contains(msg, "connection refused"):
		return fmt.Errorf("port closed (no SNMP agent at this address)")
	case strings.Contains(msg, "unknown user") || strings.Contains(msg, "wrong digest") || strings.Contains(msg, "authentication"):
		return fmt.Errorf("SNMPv3 login refused (check user, protocols and passwords): %s", msg)
	}
	return err
}

func snmpExtract(ctx context.Context, g *gosnmp.GoSNMP, metrics []Metric) ([]Sample, error) {
	// scalar OIDs (values and labels of single-value metrics) in a few GET requests
	var scalarList []string
	seen := map[string]bool{}
	addScalar := func(o string) {
		if o = normOID(o); !seen[o] {
			seen[o] = true
			scalarList = append(scalarList, o)
		}
	}
	for _, m := range metrics {
		if m.OID != "" {
			addScalar(m.OID)
			for _, src := range m.Labels {
				addScalar(src)
			}
		}
	}
	scalars := map[string]gosnmp.SnmpPDU{}
	for i := 0; i < len(scalarList); i += snmpChunkOIDs {
		chunk := scalarList[i:min(i+snmpChunkOIDs, len(scalarList))]
		pkt, err := g.Get(chunk)
		if err != nil {
			return nil, snmpError(err)
		}
		if pkt.Error != gosnmp.NoError && g.Version == gosnmp.Version1 {
			// SNMPv1 rejects the whole request for one unknown OID: ask one by one
			for _, o := range chunk {
				if p, err := g.Get([]string{o}); err == nil && p.Error == gosnmp.NoError {
					for _, pdu := range p.Variables {
						scalars[normOID(pdu.Name)] = pdu
					}
				}
			}
			continue
		}
		for _, pdu := range pkt.Variables {
			scalars[normOID(pdu.Name)] = pdu
		}
	}

	// table columns, each walked once
	walks := map[string]map[string]gosnmp.SnmpPDU{}
	walk := func(col string) (map[string]gosnmp.SnmpPDU, error) {
		col = normOID(col)
		if rows, ok := walks[col]; ok {
			return rows, nil
		}
		rows := map[string]gosnmp.SnmpPDU{}
		fn := func(pdu gosnmp.SnmpPDU) error {
			if len(rows) >= snmpMaxRows {
				return fmt.Errorf("more than %d rows under %s", snmpMaxRows, col)
			}
			idx := strings.TrimPrefix(normOID(pdu.Name), col+".")
			rows[idx] = pdu
			return ctx.Err()
		}
		var err error
		if g.Version == gosnmp.Version1 {
			err = g.Walk(col, fn)
		} else {
			err = g.BulkWalk(col, fn)
		}
		if err != nil {
			return nil, snmpError(err)
		}
		walks[col] = rows
		return rows, nil
	}

	var out []Sample
	var problems []string
	for _, m := range metrics {
		if m.OID != "" {
			pdu, ok := scalars[normOID(m.OID)]
			raw, has := pduText(pdu)
			if !ok || !has {
				problems = append(problems, fmt.Sprintf("%s: OID %s not available", m.Name, normOID(m.OID)))
				continue
			}
			s := Sample{Name: m.Name, Labels: map[string]string{}}
			for l, src := range m.Labels {
				s.Labels[l], _ = pduText(scalars[normOID(src)])
			}
			if err := setValue(&s, m, raw); err != nil {
				problems = append(problems, m.Name+": "+err.Error())
				continue
			}
			out = append(out, s)
			continue
		}
		rows, err := walk(m.Walk)
		if err != nil {
			return out, err
		}
		if len(rows) == 0 {
			if !m.Optional { // optional: an empty table is normal (e.g. no active alarm)
				problems = append(problems, fmt.Sprintf("%s: no rows under %s", m.Name, normOID(m.Walk)))
			}
			continue
		}
		labelCols := map[string]map[string]gosnmp.SnmpPDU{}
		for l, src := range m.Labels {
			if src == "index" {
				continue
			}
			if labelCols[l], err = walk(src); err != nil {
				return out, err
			}
		}
		for _, idx := range sortedIndexes(rows) {
			raw, has := pduText(rows[idx])
			if !has {
				continue
			}
			s := Sample{Name: m.Name, Labels: map[string]string{}}
			for l, src := range m.Labels {
				if src == "index" {
					s.Labels[l] = idx
				} else {
					s.Labels[l], _ = pduText(labelCols[l][idx])
				}
			}
			if err := setValue(&s, m, raw); err != nil {
				problems = append(problems, fmt.Sprintf("%s[%s]: %v", m.Name, idx, err))
				continue
			}
			out = append(out, s)
			if len(out) > snmpMaxRows {
				return out, fmt.Errorf("more than %d values", snmpMaxRows)
			}
		}
	}
	if len(problems) > 0 {
		if len(problems) > 5 {
			problems = append(problems[:5], fmt.Sprintf("… %d more", len(problems)-5))
		}
		return out, fmt.Errorf("%s", strings.Join(problems, "; "))
	}
	return out, nil
}

func setValue(s *Sample, m Metric, raw string) error {
	if m.Const != nil {
		s.Value = *m.Const
		return nil
	}
	v, err := toNumber(m, raw)
	s.Value = v
	return err
}

// sortedIndexes orders table rows by their numeric index ("2" before "10").
func sortedIndexes(rows map[string]gosnmp.SnmpPDU) []string {
	out := make([]string, 0, len(rows))
	for k := range rows {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := strings.Split(out[i], "."), strings.Split(out[j], ".")
		for k := 0; k < len(a) && k < len(b); k++ {
			x, ex := strconv.ParseUint(a[k], 10, 64)
			y, ey := strconv.ParseUint(b[k], 10, 64)
			if ex != nil || ey != nil {
				if a[k] != b[k] {
					return a[k] < b[k]
				}
				continue
			}
			if x != y {
				return x < y
			}
		}
		return len(a) < len(b)
	})
	return out
}

// pduText renders a value as text: numbers in decimal, printable strings as they are,
// other octet strings (MAC addresses, binary) as colon-separated hex.
func pduText(p gosnmp.SnmpPDU) (string, bool) {
	switch p.Type {
	case gosnmp.NoSuchObject, gosnmp.NoSuchInstance, gosnmp.EndOfMibView, gosnmp.Null, gosnmp.UnknownType:
		return "", false
	case gosnmp.OctetString, gosnmp.BitString, gosnmp.Opaque:
		b, _ := p.Value.([]byte)
		return octets(b), true
	case gosnmp.ObjectIdentifier, gosnmp.IPAddress:
		return normOID(fmt.Sprint(p.Value)), true
	case gosnmp.OpaqueFloat:
		f, _ := p.Value.(float32)
		return strconv.FormatFloat(float64(f), 'g', -1, 32), true
	case gosnmp.OpaqueDouble:
		f, _ := p.Value.(float64)
		return strconv.FormatFloat(f, 'g', -1, 64), true
	}
	if p.Value == nil {
		return "", false
	}
	return gosnmp.ToBigInt(p.Value).String(), true
}

func octets(b []byte) string {
	t := strings.TrimRight(string(b), "\x00")
	printable := utf8.ValidString(t)
	for _, r := range t {
		if !unicode.IsPrint(r) && r != '\t' && r != '\n' && r != '\r' {
			printable = false
			break
		}
	}
	if printable {
		return strings.TrimSpace(t)
	}
	h := hex.EncodeToString(b)
	var sb strings.Builder
	for i := 0; i < len(h); i += 2 {
		if i > 0 {
			sb.WriteByte(':')
		}
		sb.WriteString(h[i : i+2])
	}
	return sb.String()
}
