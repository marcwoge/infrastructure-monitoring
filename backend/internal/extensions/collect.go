// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

import (
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // HTTP digest authentication (RFC 2617) mandates MD5
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const maxResponse = 4 << 20

// Sample is one collected value.
type Sample struct {
	Name   string            `json:"name"`
	Labels map[string]string `json:"labels,omitempty"`
	Value  float64           `json:"value"`
}

// RequestResult reports what one request did (shown by "Test" in the web UI).
type RequestResult struct {
	ID       string `json:"id"`
	Status   int    `json:"status,omitempty"`
	Error    string `json:"error,omitempty"`
	Warning  string `json:"warning,omitempty"` // some values missing, the request itself worked
	Optional bool   `json:"optional,omitempty"`
	Samples  int    `json:"samples"`
	// Details are lines for the test output, e.g. raw registers and decoded value per Modbus read.
	Details []string `json:"details,omitempty"`
}

// Result of one collection run.
type Result struct {
	Up       bool            `json:"up"`
	Samples  []Sample        `json:"samples"`
	Requests []RequestResult `json:"requests"`
	Duration time.Duration   `json:"durationMs"`
}

// Values are the settings of one instance (secrets already decrypted).
type Values map[string]string

var placeholder = regexp.MustCompile(`\{\{\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:\|\s*(url|xml|json)\s*)?\}\}`)

// Expand replaces {{key}}, {{key|url}}, {{key|xml}} and {{key|json}} with instance values.
func Expand(tpl string, v Values) string {
	return placeholder.ReplaceAllStringFunc(tpl, func(m string) string {
		p := placeholder.FindStringSubmatch(m)
		val := v[p[1]]
		switch p[2] {
		case "url":
			return url.QueryEscape(val)
		case "xml":
			return html.EscapeString(val)
		case "json":
			var b bytes.Buffer
			enc := json.NewEncoder(&b)
			enc.SetEscapeHTML(false)
			_ = enc.Encode(val)
			s := strings.TrimSpace(b.String())
			return s[1 : len(s)-1]
		}
		return val
	})
}

// DialFunc opens the connections of package requests (see netguard.Guard.DialContext).
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Poll runs all requests of a device for one instance.
func Poll(ctx context.Context, d *Device, v Values) Result {
	return PollWith(ctx, d, v, nil)
}

// PollWith is Poll with connections opened by dial (nil = net.Dialer). The core passes its
// network guard, so packages cannot reach the core itself or the stack's internal services.
func PollWith(ctx context.Context, d *Device, v Values, dial DialFunc) Result {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, time.Duration(d.Collect.Timeout))
	defer cancel()
	res := Result{Up: true, Samples: []Sample{}}
	docs := docCache{}
	token := ""
	if l := d.Collect.Login; l != nil {
		var rr RequestResult
		token, rr = runLogin(ctx, d, l, v, dial)
		if rr.Error != "" {
			res.Up = false
		}
		res.Requests = append(res.Requests, rr)
		if lo := l.logoutRequest(); lo != nil && token != "" {
			defer func() {
				// the poll's deadline may have passed; the session should end anyway
				lctx, lcancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
				defer lcancel()
				_, _, _ = doHTTP(lctx, d, lo, v, dial, token)
			}()
		}
	}
	for i := range d.Collect.Requests {
		r := &d.Collect.Requests[i]
		var samples []Sample
		var rr RequestResult
		switch {
		case r.Format == "snmp":
			samples, rr = runSNMP(ctx, d, r, v, dial)
		case r.Format == "nut":
			samples, rr = runNUT(ctx, d, r, v, dial)
		case r.Format == "modbus":
			samples, rr = runModbus(ctx, d, r, v, dial)
		case r.Format == "bacnet":
			samples, rr = runBACnet(ctx, d, r, v, dial)
		case r.Format == "mqtt":
			samples, rr = runMQTT(ctx, d, r, v, dial)
		case r.Auth != nil && r.Auth.Type == "login" && token == "":
			rr = RequestResult{ID: r.ID, Error: "not sent – the login failed"}
		default:
			samples, rr = runRequest(ctx, d, r, v, dial, token, docs)
		}
		rr.Optional = r.Optional
		if rr.Error != "" && !r.Optional {
			res.Up = false
		}
		rr.Samples = len(samples)
		res.Samples = append(res.Samples, samples...)
		res.Requests = append(res.Requests, rr)
	}
	res.Duration = time.Since(start)
	return res
}

// runLogin sends collect.login and returns the session token from its answer.
func runLogin(ctx context.Context, d *Device, l *Login, v Values, dial DialFunc) (string, RequestResult) {
	rr := RequestResult{ID: "login"}
	body, status, err := doHTTP(ctx, d, l.request(), v, dial, "")
	rr.Status = status
	switch {
	case err != nil:
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		err = fmt.Errorf("HTTP %d – login refused (check user, password and permissions)", status)
	case status == http.StatusBadRequest:
		// OAuth2 servers answer wrong credentials of a password grant with 400 invalid_grant
		err = fmt.Errorf("HTTP 400 – login rejected (wrong user or password, or the server does not accept the request)")
	case status < 200 || status > 299:
		err = fmt.Errorf("HTTP %d", status)
	}
	if err == nil {
		var doc any
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.UseNumber()
		if dec.Decode(&doc) != nil {
			err = fmt.Errorf("login answer is not JSON")
		} else if n, ok := (jsonNode{doc}).lookup(l.Token); !ok {
			err = fmt.Errorf("login answer has no %q", l.Token)
		} else if t, _ := n.text(); strings.TrimSpace(t) == "" {
			err = fmt.Errorf("login answer has no %q", l.Token)
		} else {
			return strings.TrimSpace(t), rr
		}
	}
	rr.Error = err.Error()
	return "", rr
}

func runRequest(ctx context.Context, d *Device, r *Request, v Values, dial DialFunc, token string, docs docCache) ([]Sample, RequestResult) {
	client, done := newHTTPClient(r, v, dial)
	defer done()
	if len(r.Follow) > 0 {
		return runFollow(ctx, client, d, r, v, token, docs)
	}
	rr := RequestResult{ID: r.ID}
	body, status, err := sendHTTP(ctx, client, d, r, v, token, Expand(r.URL, v), r.Method, Expand(r.Body, v))
	rr.Status = status
	if err == nil {
		err = statusError(status)
	}
	if err != nil {
		rr.Error = err.Error()
		return nil, rr
	}
	samples, err := extract(r, body)
	if err != nil {
		// values missing in an otherwise valid answer (e.g. a field another version does not have)
		if len(samples) > 0 {
			rr.Warning = err.Error()
		} else {
			rr.Error = err.Error()
		}
	}
	return samples, rr
}

// statusError turns an HTTP status other than 2xx into an error.
func statusError(status int) error {
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return fmt.Errorf("HTTP %d – login refused (check user, password and permissions)", status)
	case status < 200 || status > 299:
		return fmt.Errorf("HTTP %d", status)
	}
	return nil
}

// doHTTP sends one request; token is the session token of collect.login (auth type login).
func doHTTP(ctx context.Context, d *Device, r *Request, v Values, dial DialFunc, token string) ([]byte, int, error) {
	client, done := newHTTPClient(r, v, dial)
	defer done()
	return sendHTTP(ctx, client, d, r, v, token, Expand(r.URL, v), r.Method, Expand(r.Body, v))
}

// newHTTPClient returns the client for a request (and the documents it follows): connections
// through dial, the request's TLS setting, no redirects. done closes its idle connections.
func newHTTPClient(r *Request, v Values, dial DialFunc) (client *http.Client, done func()) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if dial != nil {
		// an HTTP proxy from the environment would connect on our behalf, bypassing the guard
		transport.Proxy = nil
		transport.DialContext = dial
	}
	if Expand(string(r.Insecure), v) == "true" {
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // opt-in per request for devices with self-signed certificates
	}
	client = &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return client, transport.CloseIdleConnections
}

// sendHTTP sends the request to target (already expanded) with the request's headers and auth.
func sendHTTP(ctx context.Context, client *http.Client, d *Device, r *Request, v Values, token, target, method, body string) ([]byte, int, error) {
	u, err := url.Parse(target)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, 0, fmt.Errorf("invalid URL %q", target)
	}
	if err := checkCredentialTarget(d, r, v, u.Hostname()); err != nil {
		return nil, 0, err
	}
	build := func() (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, method, target, strings.NewReader(body))
		if err != nil {
			return nil, err
		}
		for k, val := range r.Headers {
			req.Header.Set(k, Expand(val, v))
		}
		if a := r.Auth; a != nil {
			switch a.Type {
			case "basic":
				// optional credentials: send none when both are empty (e.g. a public API)
				if user, pw := Expand(a.Username, v), Expand(a.Password, v); user != "" || pw != "" {
					req.SetBasicAuth(user, pw)
				}
			case "bearer":
				req.Header.Set("Authorization", "Bearer "+Expand(a.Token, v))
			case "login":
				if l := d.Collect.Login; l != nil && l.Header != "" {
					req.Header.Set(l.Header, token)
				} else {
					req.Header.Set("Authorization", "Bearer "+token)
				}
			}
		}
		return req, nil
	}
	req, err := build()
	if err != nil {
		return nil, 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, hideURL(err)
	}
	if resp.StatusCode == http.StatusUnauthorized && r.Auth != nil && r.Auth.Type == "digest" {
		challenge := resp.Header.Get("WWW-Authenticate")
		drain(resp)
		req, err = build()
		if err != nil {
			return nil, 0, err
		}
		auth, err := digestAuth(challenge, method, req.URL.RequestURI(), Expand(r.Auth.Username, v), Expand(r.Auth.Password, v))
		if err != nil {
			return nil, http.StatusUnauthorized, err
		}
		req.Header.Set("Authorization", auth)
		if resp, err = client.Do(req); err != nil {
			return nil, 0, hideURL(err)
		}
	}
	defer drain(resp)
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	return data, resp.StatusCode, err
}

// hideURL removes path and query from transport errors: they may carry settings such as API keys
// ("?apikey={{token}}"), and the error is stored and shown as the instance's last error.
func hideURL(err error) error {
	var ue *url.Error
	if !errors.As(err, &ue) {
		return err
	}
	host := ""
	if u, perr := url.Parse(ue.URL); perr == nil {
		host = u.Scheme + "://" + u.Host
	}
	return fmt.Errorf("%s %s: %w", ue.Op, host, ue.Err)
}

func drain(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponse))
	_ = resp.Body.Close()
}

var digestParam = regexp.MustCompile(`(\w+)=("([^"]*)"|[^,\s]*)`)

// digestAuth answers an HTTP digest challenge (RFC 2617/7616, MD5, qop=auth).
func digestAuth(challenge, method, uri, user, pass string) (string, error) {
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(challenge)), "digest ") {
		return "", fmt.Errorf("server did not offer digest authentication")
	}
	p := map[string]string{}
	for _, m := range digestParam.FindAllStringSubmatch(challenge[7:], -1) {
		val := m[2]
		if strings.HasPrefix(val, `"`) {
			val = m[3]
		}
		p[strings.ToLower(m[1])] = val
	}
	if alg := strings.ToUpper(p["algorithm"]); alg != "" && alg != "MD5" {
		return "", fmt.Errorf("unsupported digest algorithm %s", alg)
	}
	h := func(s string) string { sum := md5.Sum([]byte(s)); return hex.EncodeToString(sum[:]) } //nolint:gosec
	ha1 := h(user + ":" + p["realm"] + ":" + pass)
	ha2 := h(method + ":" + uri)
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	cnonce := hex.EncodeToString(b)
	header := fmt.Sprintf(`Digest username=%q, realm=%q, nonce=%q, uri=%q`, user, p["realm"], p["nonce"], uri)
	if strings.Contains(p["qop"], "auth") {
		resp := h(ha1 + ":" + p["nonce"] + ":00000001:" + cnonce + ":auth:" + ha2)
		header += fmt.Sprintf(`, qop=auth, nc=00000001, cnonce=%q, response=%q`, cnonce, resp)
	} else {
		header += fmt.Sprintf(`, response=%q`, h(ha1+":"+p["nonce"]+":"+ha2))
	}
	if p["opaque"] != "" {
		header += fmt.Sprintf(`, opaque=%q`, p["opaque"])
	}
	if p["algorithm"] != "" {
		header += ", algorithm=" + p["algorithm"]
	}
	return header, nil
}

// ---------- extraction ----------

func extract(r *Request, body []byte) ([]Sample, error) {
	switch r.Format {
	case "prometheus":
		return parseExposition(body, r.Include, r.Prefix)
	case "text":
		return extractText(r.Metrics, string(body))
	case "json":
		var doc any
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.UseNumber()
		if err := dec.Decode(&doc); err != nil {
			return nil, fmt.Errorf("response is not JSON: %w", err)
		}
		return extractTree(r.Metrics, jsonNode{doc})
	case "xml":
		root, err := parseXML(body)
		if err != nil {
			return nil, fmt.Errorf("response is not XML: %w", err)
		}
		return extractTree(r.Metrics, root)
	}
	return nil, fmt.Errorf("unknown format %q", r.Format)
}

// node abstracts JSON and XML documents for path lookups.
type node interface {
	lookup(path string) (node, bool)
	each(path string) []node
	text() (string, bool)
}

func extractTree(metrics []Metric, root node) ([]Sample, error) {
	return extractTreeWith(metrics, root, nil)
}

// extractTreeWith is extractTree with wrap applied to each element of "each" (see runFollow).
func extractTreeWith(metrics []Metric, root node, wrap func(node) node) ([]Sample, error) {
	var out []Sample
	var problems []string
	for _, m := range metrics {
		items := []node{root}
		if m.Each != "" {
			items = root.each(m.Each)
			if wrap != nil {
				for i := range items {
					items[i] = wrap(items[i])
				}
			}
		}
		for _, it := range items {
			s, err := sampleFrom(m, it)
			if errors.Is(err, errNull) {
				continue // the source reports no value (JSON null), e.g. a disk without sensor
			}
			if err != nil {
				problems = append(problems, m.Name+": "+err.Error())
				continue
			}
			out = append(out, s)
		}
	}
	if len(problems) > 0 {
		return out, fmt.Errorf("%s", strings.Join(problems, "; "))
	}
	return out, nil
}

func sampleFrom(m Metric, n node) (Sample, error) {
	s := Sample{Name: m.Name, Labels: map[string]string{}}
	for l, path := range m.Labels {
		if c, ok := n.lookup(path); ok {
			if t, ok := c.text(); ok {
				s.Labels[l] = t
				continue
			}
		}
		s.Labels[l] = ""
	}
	if m.Const != nil {
		s.Value = *m.Const
		return s, nil
	}
	c, ok := n.lookup(m.Value)
	if !ok && m.Optional {
		// the field may be missing (e.g. left out instead of null, or only in newer versions)
		return s, errNull
	}
	if !ok {
		return s, fmt.Errorf("%q not found", m.Value)
	}
	if j, isJSON := c.(jsonNode); isJSON && j.v == nil {
		return s, errNull
	}
	raw, _ := c.text()
	v, err := toNumber(m, raw)
	if err != nil {
		return s, err
	}
	s.Value = v
	return s, nil
}

// errNull marks a JSON null value: no sample and no warning.
var errNull = errors.New("null")

// timeLayouts are the date formats of metrics with "timestamp"; without a zone they are UTC.
// RFC 3339 also with a zone offset without colon (+0000) and fractions of a second; without a zone: UTC
var timeLayouts = []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999Z0700", "2006-01-02T15:04:05.999999999",
	"2006-01-02 15:04:05.999999999", "2006-01-02 15:04", "2006-01-02"}

func toNumber(m Metric, raw string) (float64, error) {
	raw = strings.TrimSpace(raw)
	var v float64
	if m.Timestamp {
		if raw == "" {
			return 0, errNull // no date, e.g. a license that never expires
		}
		if f, err := strconv.ParseFloat(raw, 64); err == nil {
			v = f // already Unix seconds
		} else {
			ok := false
			for _, layout := range timeLayouts {
				if t, err := time.Parse(layout, raw); err == nil {
					v, ok = float64(t.UnixNano())/1e9, true
					break
				}
			}
			if !ok {
				return 0, fmt.Errorf("value %q is not a date (e.g. 2026-12-31 or RFC 3339)", raw)
			}
		}
	} else if mv, ok := m.Map[raw]; ok {
		v = mv
	} else if f, err := strconv.ParseFloat(raw, 64); err == nil && len(m.Map) == 0 {
		v = f
	} else if mv, ok := m.Map["*"]; ok {
		v = mv
	} else if b, err := strconv.ParseBool(raw); err == nil {
		v = map[bool]float64{true: 1, false: 0}[b]
	} else if f, err := strconv.ParseFloat(raw, 64); err == nil {
		v = f
	} else {
		return 0, fmt.Errorf("value %q is not a number (add a map)", raw)
	}
	if m.Scale != 0 {
		v *= m.Scale
	}
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, fmt.Errorf("value %q is not a finite number", raw)
	}
	return v, nil
}

func extractText(metrics []Metric, body string) ([]Sample, error) {
	var out []Sample
	var problems []string
	for _, m := range metrics {
		re := regexp.MustCompile(m.Regex) // validated in the manifest
		matches := re.FindAllStringSubmatch(body, 1000)
		if len(matches) == 0 {
			problems = append(problems, m.Name+": no match")
			continue
		}
		for _, match := range matches {
			s := Sample{Name: m.Name, Labels: map[string]string{}}
			for i, name := range re.SubexpNames() {
				if name != "" && name != "value" {
					if _, ok := m.Labels[name]; ok || len(m.Labels) == 0 {
						s.Labels[name] = match[i]
					}
				}
			}
			if m.Const != nil {
				s.Value = *m.Const
			} else {
				v, err := toNumber(m, match[re.SubexpIndex("value")])
				if errors.Is(err, errNull) {
					continue
				}
				if err != nil {
					problems = append(problems, m.Name+": "+err.Error())
					continue
				}
				s.Value = v
			}
			out = append(out, s)
		}
	}
	if len(problems) > 0 {
		return out, fmt.Errorf("%s", strings.Join(problems, "; "))
	}
	return out, nil
}

// ---------- JSON paths: "a.b[0].c", "items.#" (count), lists with each: "items" or "items[*]" ----------

type jsonNode struct{ v any }

func splitPath(path string) []string {
	if path == "$" {
		path = ""
	}
	path = strings.TrimPrefix(strings.TrimPrefix(path, "$."), ".")
	path = strings.ReplaceAll(path, "[", ".[")
	var out []string
	for _, p := range strings.Split(path, ".") {
		if p != "" && p != "[*]" {
			out = append(out, p)
		}
	}
	return out
}

func (n jsonNode) lookup(path string) (node, bool) {
	cur := n.v
	for _, seg := range splitPath(path) {
		if seg == "#" {
			// "list.#": the number of elements of a list (or keys of an object), e.g. "partitions.#"
			switch c := cur.(type) {
			case []any:
				cur = json.Number(strconv.Itoa(len(c)))
			case map[string]any:
				cur = json.Number(strconv.Itoa(len(c)))
			case nil:
				return jsonNode{nil}, true
			default:
				return nil, false
			}
			continue
		}
		switch c := cur.(type) {
		case nil:
			// below a JSON null there is no value either: {"expires": null} for "expires.date"
			return jsonNode{nil}, true
		case map[string]any:
			v, ok := c[seg]
			if !ok {
				return nil, false
			}
			cur = v
		case []any:
			i, err := strconv.Atoi(strings.Trim(seg, "[]"))
			if err != nil || i < 0 || i >= len(c) {
				return nil, false
			}
			cur = c[i]
		default:
			return nil, false
		}
	}
	return jsonNode{cur}, true
}

func (n jsonNode) each(path string) []node {
	c, ok := n.lookup(path)
	if !ok {
		return nil
	}
	var out []node
	switch v := c.(jsonNode).v.(type) {
	case []any:
		for _, x := range v {
			out = append(out, jsonNode{x})
		}
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			// "$key" gives access to the object key of each element
			item := map[string]any{"$key": k}
			if m, ok := v[k].(map[string]any); ok {
				for mk, mv := range m {
					item[mk] = mv
				}
			} else {
				item["$value"] = v[k]
			}
			out = append(out, jsonNode{item})
		}
	}
	return out
}

func (n jsonNode) text() (string, bool) {
	switch v := n.v.(type) {
	case string:
		return v, true
	case json.Number:
		return v.String(), true
	case bool:
		return strconv.FormatBool(v), true
	case nil:
		return "", true
	}
	return "", false
}

// ---------- XML paths: "Name" (first element anywhere), "Parent/Name", "@attr" ----------

type xmlNode struct {
	name     string
	attrs    map[string]string
	value    string
	children []*xmlNode
}

func parseXML(body []byte) (*xmlNode, error) {
	dec := xml.NewDecoder(bytes.NewReader(body))
	dec.Strict = false
	root := &xmlNode{name: "#document"}
	stack := []*xmlNode{root}
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			n := &xmlNode{name: t.Name.Local, attrs: map[string]string{}}
			for _, a := range t.Attr {
				n.attrs[a.Name.Local] = a.Value
			}
			parent := stack[len(stack)-1]
			parent.children = append(parent.children, n)
			stack = append(stack, n)
		case xml.EndElement:
			if len(stack) > 1 {
				stack = stack[:len(stack)-1]
			}
		case xml.CharData:
			cur := stack[len(stack)-1]
			cur.value += string(t)
		}
	}
	if len(root.children) == 0 {
		return nil, fmt.Errorf("empty document")
	}
	return root, nil
}

// find returns all descendants matching the "/"-separated local names (first segment anywhere).
func (n *xmlNode) find(path string, firstOnly bool) []*xmlNode {
	segs := strings.Split(strings.Trim(path, "/"), "/")
	var out []*xmlNode
	var walk func(x *xmlNode) bool
	walk = func(x *xmlNode) bool {
		for _, c := range x.children {
			if c.name == segs[0] {
				for _, m := range c.descend(segs[1:]) {
					out = append(out, m)
					if firstOnly {
						return true
					}
				}
			}
			if walk(c) {
				return true
			}
		}
		return false
	}
	walk(n)
	return out
}

func (n *xmlNode) descend(segs []string) []*xmlNode {
	if len(segs) == 0 {
		return []*xmlNode{n}
	}
	var out []*xmlNode
	for _, c := range n.children {
		if c.name == segs[0] {
			out = append(out, c.descend(segs[1:])...)
		}
	}
	return out
}

func (n *xmlNode) lookup(path string) (node, bool) {
	if strings.HasPrefix(path, "@") {
		v, ok := n.attrs[path[1:]]
		return &xmlNode{value: v}, ok
	}
	if path == "." || path == "" {
		return n, true
	}
	found := n.find(path, true)
	if len(found) == 0 {
		return nil, false
	}
	return found[0], true
}

func (n *xmlNode) each(path string) []node {
	var out []node
	for _, x := range n.find(path, false) {
		out = append(out, x)
	}
	return out
}

func (n *xmlNode) text() (string, bool) { return strings.TrimSpace(n.value), true }

// ---------- Prometheus text exposition ----------

var expositionLine = regexp.MustCompile(`^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{(.*)\})?\s+(\S+)(\s+\d+)?$`)
var expositionLabel = regexp.MustCompile(`([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\]|\\.)*)"`)

func parseExposition(body []byte, include, prefix string) ([]Sample, error) {
	var filter *regexp.Regexp
	if include != "" {
		filter = regexp.MustCompile(include)
	}
	var out []Sample
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		m := expositionLine.FindStringSubmatch(line)
		if m == nil || (filter != nil && !filter.MatchString(m[1])) {
			continue
		}
		v, err := strconv.ParseFloat(m[4], 64)
		if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
			continue
		}
		s := Sample{Name: prefix + m[1], Labels: map[string]string{}, Value: v}
		for _, l := range expositionLabel.FindAllStringSubmatch(m[3], -1) {
			name := l[1]
			if reservedLabels[name] {
				name = "exported_" + name
			}
			val, err := strconv.Unquote(`"` + l[2] + `"`)
			if err != nil {
				val = l[2]
			}
			s.Labels[name] = val
		}
		out = append(out, s)
		if len(out) > 10000 {
			return out, fmt.Errorf("more than 10000 series – use include to filter")
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no metrics found")
	}
	return out, nil
}
