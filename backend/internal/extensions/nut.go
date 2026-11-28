// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// NUT is the upsd (Network UPS Tools server) a request queries (format "nut"). The request
// reads all variables of one UPS with the read-only command "LIST VAR" of the NUT network
// protocol (TCP, port 3493) – no login, no commands that change anything. Both fields are
// templates; unset fields refer to the standard settings "address" and "ups".
type NUT struct {
	Target string `json:"target,omitempty"` // host or host:port (default port 3493)
	UPS    string `json:"ups,omitempty"`    // UPS name as configured in ups.conf
}

func (n *NUT) nutDefaults() {
	if strings.TrimSpace(n.Target) == "" {
		n.Target = "{{address}}"
	}
	if strings.TrimSpace(n.UPS) == "" {
		n.UPS = "{{ups}}"
	}
}

// nutSettings are the standard settings of NUT packages, added when a request uses them and
// the package does not define them itself.
func nutSettings() []Setting {
	return []Setting{
		{Key: "address", Type: "text", Required: true,
			Label: Text{"en": "NUT server", "de": "NUT-Server"},
			Help:  Text{"en": "Host name or IP address of the NUT server (upsd), optionally with port (default 3493).", "de": "Hostname oder IP-Adresse des NUT-Servers (upsd), optional mit Port (Standard 3493)."}},
		{Key: "ups", Type: "text", Required: true, Default: "ups",
			Label: Text{"en": "UPS name", "de": "USV-Name"},
			Help:  Text{"en": "Name of the UPS in ups.conf on the NUT server, as listed by \"upsc -l\".", "de": "Name der USV in der ups.conf des NUT-Servers, wie ihn „upsc -l“ anzeigt."}},
	}
}

func addNUTSettings(d *Device) {
	used := map[string]bool{}
	for _, r := range d.Collect.Requests {
		if r.NUT == nil {
			continue
		}
		for _, t := range []string{r.NUT.Target, r.NUT.UPS} {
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
	for _, s := range nutSettings() {
		if used[s.Key] && !have[s.Key] {
			add = append(add, s)
		}
	}
	if len(add) > 0 {
		d.Settings = append(add, d.Settings...)
	}
}

// validateNUTMetric checks one metric of a NUT request: value names a variable.
func validateNUTMetric(mt Metric, fail func(string, ...any), mp string) {
	if mt.Value == "" && mt.Const == nil {
		fail("%s: value (a NUT variable such as battery.charge) or const required", mp)
	}
	if mt.Each != "" || mt.Regex != "" || mt.OID != "" || mt.Walk != "" {
		fail("%s: each, regex, oid and walk are not used with NUT", mp)
	}
}

// ---------- polling ----------

const (
	nutDefaultPort = "3493"
	nutMaxVars     = 2000
	nutMaxLines    = 4000 // BEGIN, VAR and END lines of one answer
	nutMaxLine     = 4096
)

// nutUPSName limits the UPS name to the characters NUT allows, so it cannot inject commands.
var nutUPSName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

func runNUT(ctx context.Context, d *Device, r *Request, v Values, dial DialFunc) ([]Sample, RequestResult) {
	rr := RequestResult{ID: r.ID}
	vars, err := nutListVars(ctx, r.NUT, v, dial, func(host string) error { return checkCredentialTarget(d, r, v, host) })
	if err != nil {
		rr.Error = err.Error()
		return nil, rr
	}
	samples, err := extractTree(r.Metrics, nutNode{vars: vars})
	if err != nil {
		if len(samples) > 0 {
			rr.Warning = err.Error()
		} else {
			rr.Error = err.Error()
		}
	}
	return samples, rr
}

// nutListVars connects to upsd and returns the variables of one UPS ("LIST VAR <ups>").
func nutListVars(ctx context.Context, n *NUT, v Values, dial DialFunc, allow func(host string) error) (map[string]string, error) {
	if n == nil {
		n = &NUT{}
	}
	cfg := *n
	cfg.nutDefaults()
	target := strings.TrimSpace(Expand(cfg.Target, v))
	host, port := target, nutDefaultPort
	if h, p, err := net.SplitHostPort(target); err == nil {
		host, port = h, p
	}
	host = strings.Trim(host, "[]")
	pn, err := strconv.Atoi(port)
	if host == "" || strings.ContainsAny(host, " /?#@") || err != nil || pn < 1 || pn > 65535 {
		return nil, fmt.Errorf("invalid NUT server %q (host or host:port)", target)
	}
	ups := strings.TrimSpace(Expand(cfg.UPS, v))
	if !nutUPSName.MatchString(ups) {
		return nil, fmt.Errorf("invalid UPS name %q (letters, digits, \"-\", \"_\" and \".\")", ups)
	}
	if allow != nil {
		if err := allow(host); err != nil {
			return nil, err
		}
	}
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	addr := net.JoinHostPort(host, port)
	conn, err := dial(ctx, "tcp", addr)
	if err != nil {
		if strings.Contains(err.Error(), "connection refused") {
			return nil, fmt.Errorf("NUT server %s: port closed (is upsd listening on this address? see LISTEN in upsd.conf)", addr)
		}
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	}
	if _, err := fmt.Fprintf(conn, "LIST VAR %s\n", ups); err != nil {
		return nil, fmt.Errorf("NUT server %s: %w", addr, err)
	}
	vars, err := nutReadList(bufio.NewReaderSize(conn, nutMaxLine), ups)
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return nil, fmt.Errorf("NUT server %s: no answer in time", addr)
		}
		return nil, err
	}
	// end the session politely; the answer does not matter
	_, _ = fmt.Fprint(conn, "LOGOUT\n")
	return vars, nil
}

// nutReadList reads the answer to "LIST VAR <ups>":
//
//	BEGIN LIST VAR <ups>
//	VAR <ups> <name> "<value>"
//	END LIST VAR <ups>
func nutReadList(rd *bufio.Reader, ups string) (map[string]string, error) {
	vars := map[string]string{}
	begun := false
	for lines := 0; ; lines++ {
		// a server repeating the same VAR line would otherwise keep us busy until the timeout
		if lines > nutMaxLines {
			return nil, fmt.Errorf("answer of the NUT server longer than %d lines", nutMaxLines)
		}
		line, err := nutLine(rd)
		if err != nil {
			if !begun {
				return nil, fmt.Errorf("NUT server closed the connection without an answer: %w", err)
			}
			return nil, fmt.Errorf("answer of the NUT server ends early: %w", err)
		}
		switch {
		case strings.HasPrefix(line, "ERR "):
			return nil, nutError(strings.TrimSpace(line[4:]), ups)
		case !begun:
			if line != "BEGIN LIST VAR "+ups {
				return nil, fmt.Errorf("not a NUT server (unexpected answer %q)", short(line))
			}
			begun = true
		case line == "END LIST VAR "+ups:
			return vars, nil
		case strings.HasPrefix(line, "VAR "+ups+" "):
			name, value, ok := nutVar(line[len("VAR "+ups+" "):])
			if !ok {
				return nil, fmt.Errorf("invalid line in the answer of the NUT server: %q", short(line))
			}
			if len(vars) >= nutMaxVars {
				return nil, fmt.Errorf("more than %d variables", nutMaxVars)
			}
			vars[name] = value
		default:
			return nil, fmt.Errorf("invalid line in the answer of the NUT server: %q", short(line))
		}
	}
}

// nutLine reads one line (without the line end) of at most nutMaxLine bytes.
func nutLine(rd *bufio.Reader) (string, error) {
	line, err := rd.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		return "", fmt.Errorf("line longer than %d bytes", nutMaxLine)
	}
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(line), "\r\n"), nil
}

// nutVar parses `<name> "<value>"`; inside the quotes \" and \\ are escapes.
func nutVar(s string) (string, string, bool) {
	name, rest, ok := strings.Cut(s, " ")
	if !ok || name == "" || len(rest) < 2 || rest[0] != '"' {
		return "", "", false
	}
	var b strings.Builder
	for i := 1; i < len(rest); i++ {
		switch c := rest[i]; c {
		case '\\':
			if i+1 >= len(rest) {
				return "", "", false
			}
			i++
			b.WriteByte(rest[i])
		case '"':
			if strings.TrimSpace(rest[i+1:]) != "" {
				return "", "", false
			}
			return name, b.String(), true
		default:
			b.WriteByte(c)
		}
	}
	return "", "", false // no closing quote
}

// nutError turns an ERR answer into a message an administrator can act on.
func nutError(msg, ups string) error {
	code, _, _ := strings.Cut(msg, " ")
	switch code {
	case "UNKNOWN-UPS":
		return fmt.Errorf("the NUT server does not know the UPS %q (check the name with \"upsc -l\")", ups)
	case "ACCESS-DENIED":
		return fmt.Errorf("the NUT server refused access (ACCESS-DENIED)")
	case "USERNAME-REQUIRED", "PASSWORD-REQUIRED":
		return fmt.Errorf("the NUT server requires a login for reading (%s); Ironwatch reads anonymously", code)
	case "DATA-STALE":
		return fmt.Errorf("the NUT driver delivers no current data (DATA-STALE) – check the connection between UPS and NUT server")
	case "DRIVER-NOT-CONNECTED":
		return fmt.Errorf("the NUT driver for %q is not running (DRIVER-NOT-CONNECTED)", ups)
	}
	return fmt.Errorf("NUT server: ERR %s", short(msg))
}

func short(s string) string {
	if len(s) > 80 {
		return s[:80] + "…"
	}
	return s
}

// nutNode looks up NUT variables by their full name ("battery.charge"). Besides the
// variables it offers the flags of ups.status: "ups.status.OB" is "1" while the status
// contains OB and "0" otherwise (only if the UPS reports ups.status at all).
type nutNode struct {
	vars  map[string]string
	value *string
}

func (n nutNode) lookup(path string) (node, bool) {
	if n.value != nil {
		return n, path == "" || path == "."
	}
	if v, ok := n.vars[path]; ok {
		return nutNode{value: &v}, true
	}
	if flag, ok := strings.CutPrefix(path, "ups.status."); ok && flag != "" {
		if status, ok := n.vars["ups.status"]; ok {
			v := "0"
			for _, f := range strings.Fields(status) {
				if f == flag {
					v = "1"
				}
			}
			return nutNode{value: &v}, true
		}
	}
	return nil, false
}

func (n nutNode) each(string) []node { return nil }

func (n nutNode) text() (string, bool) {
	if n.value == nil {
		return "", false
	}
	return *n.value, true
}
