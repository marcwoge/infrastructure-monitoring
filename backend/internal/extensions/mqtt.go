// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// MQTT subscribes to topics on an existing MQTT broker (format "mqtt") and turns the last message
// of each topic into metrics. The client speaks MQTT 3.1.1 and is subscribe-only by construction:
// it can encode CONNECT, SUBSCRIBE, PINGREQ and DISCONNECT – there is no code path that publishes.
// Unlike the other request types the connection outlives a poll: the first poll subscribes, the
// broker pushes messages in between, and each poll reads the last message per topic. The
// subscription ends when the instance has not been polled for a while.
type MQTT struct {
	Target string `json:"target,omitempty"` // host or host:port (default 1883, with TLS 8883)
	// TLS: "true" or a setting such as "{{tls}}". Certificate checks: insecureTLS of the request.
	TLS      Flag   `json:"tls,omitempty"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	// ClientCert and ClientKey (PEM) sign in with a client certificate; CA (PEM) is the authority
	// of a broker certificate that is not signed by a public one.
	ClientCert string `json:"clientCert,omitempty"`
	ClientKey  string `json:"clientKey,omitempty"`
	CA         string `json:"ca,omitempty"`
	// Topics are the topic filters to subscribe to, wildcards + and # allowed.
	Topics []string `json:"topics"`
	// Stale: a topic without a message for this long is stale – its values are left out, only
	// $age and $stale are reported. A duration ("90m") or minutes ("90"); default 1h.
	Stale NumText `json:"stale,omitempty"`
}

const (
	mqttDefaultPort    = "1883"
	mqttDefaultTLSPort = "8883"
	mqttMaxTopics      = 32
	mqttMaxMessages    = 2000      // distinct topics kept per subscription
	mqttMaxPayload     = 64 << 10  // larger messages are skipped
	mqttMaxPacket      = 1 << 20   // larger packets end the connection
	mqttKeepAlive      = 60        // seconds
	mqttDefaultStale   = time.Hour //
	mqttMaxSubs        = 1000
	mqttMinIdle        = 5 * time.Minute
)

// mqttPacketKinds are the only packet types the client can encode (no PUBLISH, no acknowledgement
// of a PUBLISH – the client subscribes with QoS 0).
var mqttPacketKinds = map[byte]string{1: "CONNECT", 8: "SUBSCRIBE", 12: "PINGREQ", 14: "DISCONNECT"}

func (m *MQTT) mqttDefaults() {
	if strings.TrimSpace(m.Target) == "" {
		m.Target = "{{address}}"
	}
}

func mqttSettings() []Setting {
	return []Setting{
		{Key: "address", Type: "text", Required: true,
			Label: Text{"en": "MQTT broker", "de": "MQTT-Broker"},
			Help:  Text{"en": "Host name or IP address of the MQTT broker, optionally with port (default 1883, with TLS 8883).", "de": "Hostname oder IP-Adresse des MQTT-Brokers, optional mit Port (Standard 1883, mit TLS 8883)."}},
	}
}

func addMQTTSettings(d *Device) {
	used := map[string]bool{}
	for _, r := range d.Collect.Requests {
		if r.MQTT == nil {
			continue
		}
		for _, m := range placeholder.FindAllStringSubmatch(r.MQTT.Target, -1) {
			used[m[1]] = true
		}
	}
	have := map[string]bool{}
	for _, s := range d.Settings {
		have[s.Key] = true
	}
	var add []Setting
	for _, s := range mqttSettings() {
		if used[s.Key] && !have[s.Key] {
			add = append(add, s)
		}
	}
	if len(add) > 0 {
		d.Settings = append(add, d.Settings...)
	}
}

// checkTopicFilter checks an MQTT topic filter (wildcards allowed).
func checkTopicFilter(f string) error {
	if f == "" || len(f) > 1024 || strings.ContainsRune(f, 0) {
		return fmt.Errorf("topic filter of 1 to 1024 characters")
	}
	levels := strings.Split(f, "/")
	for i, l := range levels {
		if strings.Contains(l, "#") && (l != "#" || i != len(levels)-1) {
			return fmt.Errorf("# only as the last level, e.g. sensors/#")
		}
		if strings.Contains(l, "+") && l != "+" {
			return fmt.Errorf("+ only as a whole level, e.g. zigbee2mqtt/+")
		}
	}
	return nil
}

// mqttMatch reports whether topic matches the filter (MQTT 3.1.1, 4.7).
func mqttMatch(filter, topic string) bool {
	f := strings.Split(filter, "/")
	t := strings.Split(topic, "/")
	if strings.HasPrefix(topic, "$") && (f[0] == "+" || f[0] == "#") {
		return false // system topics such as $SYS only match explicitly
	}
	for i, part := range f {
		if part == "#" {
			return true
		}
		if i >= len(t) || (part != "+" && part != t[i]) {
			return false
		}
	}
	return len(f) == len(t)
}

// parseStale reads a duration ("90m") or minutes ("90").
func parseStale(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return mqttDefaultStale, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		n, nerr := strconv.ParseFloat(s, 64)
		if nerr != nil {
			return 0, fmt.Errorf("stale: a duration such as 90m or a number of minutes")
		}
		d = time.Duration(n * float64(time.Minute))
	}
	if d < 10*time.Second || d > 7*24*time.Hour {
		return 0, fmt.Errorf("stale: 10s to 7 days")
	}
	return d, nil
}

// validateMQTT checks the mqtt block of a request.
func validateMQTT(m *MQTT, fail func(string, ...any), p string) {
	if f := strings.TrimSpace(string(m.TLS)); f != "" && f != "true" && f != "false" && !isTemplate(f) {
		fail("%s.tls: true, false or a setting such as {{tls}}", p)
	}
	if len(m.Topics) == 0 || len(m.Topics) > mqttMaxTopics {
		fail("%s.topics: 1 to %d topic filters", p, mqttMaxTopics)
	}
	for i, t := range m.Topics {
		if isTemplate(t) {
			continue
		}
		if err := checkTopicFilter(t); err != nil {
			fail("%s.topics[%d]: %v", p, i, err)
		}
	}
	if s := strings.TrimSpace(string(m.Stale)); s != "" && !isTemplate(s) {
		if _, err := parseStale(s); err != nil {
			fail("%s.%v", p, err)
		}
	}
	if (m.ClientCert == "") != (m.ClientKey == "") {
		fail("%s: clientCert and clientKey only together", p)
	}
}

// mqttSpecial are the values every topic has besides its payload.
func mqttSpecial(path string) bool {
	return path == "$topic" || path == "$age" || path == "$stale" || path == "$staleAfter" || strings.HasPrefix(path, "$topic.")
}

// validateMQTTMetric checks one metric of an MQTT request: each is a topic filter, value a path
// in the payload (JSON) or "." for the whole payload.
func validateMQTTMetric(mt Metric, fail func(string, ...any), mp string) {
	if mt.Value == "" && mt.Const == nil {
		fail("%s: value (a path in the JSON payload, \".\" for the whole payload, or $age/$stale) or const required", mp)
	}
	if mt.Regex != "" || mt.OID != "" || mt.Walk != "" {
		fail("%s: regex, oid and walk are not used with MQTT", mp)
	}
	if mt.Each != "" && !isTemplate(mt.Each) {
		if err := checkTopicFilter(mt.Each); err != nil {
			fail("%s.each: %v", mp, err)
		}
	}
}

// ---------- polling ----------

// mqttConfig is an MQTT block with all templates expanded: one subscription.
type mqttConfig struct {
	addr, host          string
	tls, insecure       bool
	username, password  string
	cert, key, ca       string
	topics              []string
	stale               time.Duration
	clientCertificate   []tls.Certificate
	rootCAs             *x509.CertPool
	interval            time.Duration
	subscriptionKeyHash string
}

func resolveMQTT(r *Request, v Values, interval time.Duration) (*mqttConfig, error) {
	m := *r.MQTT
	m.mqttDefaults()
	c := &mqttConfig{interval: interval}
	c.tls = strings.TrimSpace(Expand(string(m.TLS), v)) == "true"
	c.insecure = strings.TrimSpace(Expand(string(r.Insecure), v)) == "true"
	target := strings.TrimSpace(Expand(m.Target, v))
	// a URL as address is accepted as well: mqtt://host:1883, mqtts://host
	if i := strings.Index(target, "://"); i > 0 {
		switch strings.ToLower(target[:i]) {
		case "mqtts", "ssl", "tls":
			c.tls = true
		}
		target = strings.TrimRight(target[i+3:], "/")
	}
	host, port := target, mqttDefaultPort
	if c.tls {
		port = mqttDefaultTLSPort
	}
	if h, p, err := net.SplitHostPort(target); err == nil {
		host, port = h, p
	}
	host = strings.Trim(host, "[]")
	pn, err := strconv.Atoi(port)
	if host == "" || strings.ContainsAny(host, " /?#@") || err != nil || pn < 1 || pn > 65535 {
		return nil, fmt.Errorf("invalid MQTT broker %q (host or host:port)", target)
	}
	c.host, c.addr = host, net.JoinHostPort(host, port)
	c.username, c.password = Expand(m.Username, v), Expand(m.Password, v)
	c.cert, c.key, c.ca = strings.TrimSpace(Expand(m.ClientCert, v)), strings.TrimSpace(Expand(m.ClientKey, v)), strings.TrimSpace(Expand(m.CA, v))
	if c.password != "" && c.username == "" {
		return nil, fmt.Errorf("MQTT: a password needs a user name")
	}
	if (c.cert == "") != (c.key == "") {
		return nil, fmt.Errorf("MQTT: client certificate and key only together")
	}
	if (c.cert != "" || c.ca != "") && !c.tls {
		return nil, fmt.Errorf("MQTT: a client certificate or CA certificate needs TLS")
	}
	if c.cert != "" {
		pair, err := tls.X509KeyPair(normalizePEM(c.cert), normalizePEM(c.key))
		if err != nil {
			return nil, fmt.Errorf("MQTT: client certificate or key invalid (PEM expected): %v", err)
		}
		c.clientCertificate = []tls.Certificate{pair}
	}
	if c.ca != "" {
		c.rootCAs = x509.NewCertPool()
		if !c.rootCAs.AppendCertsFromPEM(normalizePEM(c.ca)) {
			return nil, fmt.Errorf("MQTT: CA certificate invalid (PEM expected)")
		}
	}
	seen := map[string]bool{}
	for _, t := range m.Topics {
		t = strings.TrimSpace(Expand(t, v))
		if t == "" || seen[t] {
			continue
		}
		if err := checkTopicFilter(t); err != nil {
			return nil, fmt.Errorf("MQTT topic %q: %v", t, err)
		}
		seen[t] = true
		c.topics = append(c.topics, t)
	}
	if len(c.topics) == 0 {
		return nil, fmt.Errorf("MQTT: no topic to subscribe to")
	}
	sort.Strings(c.topics)
	if c.stale, err = parseStale(Expand(string(m.Stale), v)); err != nil {
		return nil, fmt.Errorf("MQTT %v", err)
	}
	h := sha256.New()
	for _, part := range append([]string{c.addr, strconv.FormatBool(c.tls), strconv.FormatBool(c.insecure), c.username, c.password, c.cert, c.key, c.ca}, c.topics...) {
		_, _ = fmt.Fprintf(h, "%d:%s\x00", len(part), part)
	}
	c.subscriptionKeyHash = hex.EncodeToString(h.Sum(nil))
	return c, nil
}

var pemBlock = regexp.MustCompile(`-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END ([A-Z0-9 ]+)-----`)

// normalizePEM restores the line breaks of a PEM block pasted into a single-line field (spaces
// or literal \n instead of new lines).
func normalizePEM(s string) []byte {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "\n") {
		return []byte(s)
	}
	if strings.Contains(s, `\n`) {
		return []byte(strings.ReplaceAll(s, `\n`, "\n"))
	}
	return []byte(pemBlock.ReplaceAllStringFunc(s, func(b string) string {
		m := pemBlock.FindStringSubmatch(b)
		return "-----BEGIN " + m[1] + "-----\n" + strings.Join(strings.Fields(m[2]), "\n") + "\n-----END " + m[3] + "-----"
	}))
}

// mqttClock replaces the clock of message ages in tests (nil: time.Now).
var mqttClock atomic.Pointer[func() time.Time]

func mqttNow() time.Time {
	if f := mqttClock.Load(); f != nil {
		return (*f)()
	}
	return time.Now()
}

func runMQTT(ctx context.Context, d *Device, r *Request, v Values, dial DialFunc) ([]Sample, RequestResult) {
	rr := RequestResult{ID: r.ID}
	cfg, err := resolveMQTT(r, v, time.Duration(d.Collect.Interval))
	if err != nil {
		rr.Error = err.Error()
		return nil, rr
	}
	if err := checkCredentialTarget(d, r, v, cfg.host); err != nil {
		rr.Error = err.Error()
		return nil, rr
	}
	owner := ""
	if id, ok := ctx.Value(instanceKey{}).(int64); ok {
		owner = fmt.Sprintf("%d/%s", id, r.ID)
	}
	sub, created := mqttHub.get(cfg, dial, owner)
	st := sub.wait(ctx, created)
	if created && owner == "" && isTest(ctx) {
		// a connection test with settings no instance uses: do not keep the connection open
		defer mqttHub.release(sub)
	}
	rr.Details = st.details(cfg)
	if !st.connected && len(st.messages) == 0 {
		if st.err == "" {
			st.err = "no connection to the broker yet"
		}
		rr.Error = fmt.Sprintf("MQTT broker %s: %s", cfg.addr, st.err)
		return nil, rr
	}

	now := mqttNow()
	topics := make([]string, 0, len(st.messages))
	for t := range st.messages {
		topics = append(topics, t)
	}
	sort.Strings(topics)
	var samples []Sample
	var problems []string
	if !st.connected {
		problems = append(problems, fmt.Sprintf("connection to the broker lost (%s) – values are from before", st.err))
	}
	if st.refused != "" {
		problems = append(problems, st.refused)
	}
	for _, m := range r.Metrics {
		filter := "#"
		if m.Each != "" {
			filter = strings.TrimSpace(Expand(m.Each, v))
		}
		for _, t := range topics {
			msg := st.messages[t]
			if !mqttMatch(filter, t) {
				continue
			}
			stale := now.Sub(msg.at) > cfg.stale
			if stale && m.Const == nil && !mqttSpecial(m.Value) {
				continue // no value from an old message; $age and $stale tell
			}
			s, err := sampleFrom(m, newMQTTNode(msg, now, cfg.stale))
			if errors.Is(err, errNull) {
				continue
			}
			if err != nil {
				problems = append(problems, fmt.Sprintf("%s (%s): %v", m.Name, t, err))
				continue
			}
			samples = append(samples, s)
		}
	}
	allStale := len(topics) > 0
	for _, t := range topics {
		allStale = allStale && now.Sub(st.messages[t].at) > cfg.stale
	}
	if allStale {
		// the broker is reachable, but nothing publishes any more (e.g. the gateway is down)
		rr.Error = fmt.Sprintf("no message on %s for more than %s", strings.Join(cfg.topics, ", "), roundDuration(cfg.stale))
		return samples, rr
	}
	if len(topics) == 0 {
		msg := fmt.Sprintf("no message yet on %s", strings.Join(cfg.topics, ", "))
		if now.Sub(st.since) > cfg.stale {
			rr.Error = msg + fmt.Sprintf(" (subscribed for %s – check the topics and the permissions of the user)", roundDuration(now.Sub(st.since)))
			return nil, rr
		}
		problems = append(problems, msg)
	}
	if len(problems) > 10 {
		problems = append(problems[:10], fmt.Sprintf("… %d more", len(problems)-10))
	}
	if len(problems) > 0 {
		rr.Warning = strings.Join(problems, "; ")
	}
	return samples, rr
}

func roundDuration(d time.Duration) time.Duration {
	if d > time.Minute {
		return d.Round(time.Second)
	}
	return d.Round(100 * time.Millisecond)
}

// mqttMessage is the last message of one topic.
type mqttMessage struct {
	topic    string
	payload  []byte
	at       time.Time
	retained bool
	// unknownAge: a retained message received when subscribing – sent at some earlier time
	unknownAge bool
}

// mqttNode gives metrics access to one message: JSON paths in the payload ("." = the whole
// payload, also for plain text), $topic, $topic.N (level N, -1 the last), $age (seconds since
// the message), $stale (1 when older than stale) and $staleAfter (the stale time in seconds).
type mqttNode struct {
	msg   *mqttMessage
	doc   any
	json  bool
	now   time.Time
	stale time.Duration
}

func newMQTTNode(msg *mqttMessage, now time.Time, stale time.Duration) mqttNode {
	n := mqttNode{msg: msg, now: now, stale: stale}
	dec := json.NewDecoder(bytes.NewReader(msg.payload))
	dec.UseNumber()
	var doc any
	if dec.Decode(&doc) == nil && !dec.More() {
		n.doc, n.json = doc, true
	}
	return n
}

func textNode(s string) node { return modbusNode{value: &s} }

func (n mqttNode) lookup(path string) (node, bool) {
	switch {
	case path == "$topic":
		return textNode(n.msg.topic), true
	case strings.HasPrefix(path, "$topic."):
		levels := strings.Split(n.msg.topic, "/")
		i, err := strconv.Atoi(path[len("$topic."):])
		if err != nil {
			return nil, false
		}
		if i < 0 {
			i += len(levels)
		}
		if i < 0 || i >= len(levels) {
			return nil, false
		}
		return textNode(levels[i]), true
	case path == "$age":
		return textNode(strconv.FormatFloat(n.now.Sub(n.msg.at).Seconds(), 'f', 0, 64)), true
	case path == "$staleAfter":
		return textNode(strconv.FormatFloat(n.stale.Seconds(), 'f', 0, 64)), true
	case path == "$stale":
		return textNode(map[bool]string{true: "1", false: "0"}[n.now.Sub(n.msg.at) > n.stale]), true
	case n.json:
		return jsonNode{n.doc}.lookup(path)
	case path == "." || path == "":
		return textNode(strings.TrimSpace(string(n.msg.payload))), true
	}
	return nil, false
}

func (n mqttNode) each(string) []node { return nil }

func (n mqttNode) text() (string, bool) { return "", false }

// ---------- subscriptions ----------

type mqttHubT struct {
	mu   sync.Mutex
	subs map[string]*mqttSub
	// owners maps "instance id/request id" to the key of the subscription the instance used last,
	// so a changed configuration ends the old subscription right away instead of letting it idle
	owners map[string]string
}

// mqttHub keeps the subscriptions of this process (server or site collector runner).
var mqttHub = &mqttHubT{subs: map[string]*mqttSub{}, owners: map[string]string{}}

// instanceKey and testKey mark the context of a poll (see WithInstance and WithTest).
type instanceKey struct{}
type testKey struct{}

// WithInstance marks the polls of a stored instance: long-lived connections (MQTT) are kept per
// instance, and a changed configuration replaces the old connection at once.
func WithInstance(ctx context.Context, id int64) context.Context {
	return context.WithValue(ctx, instanceKey{}, id)
}

// WithTest marks a connection test: connections it had to open are closed afterwards.
func WithTest(ctx context.Context) context.Context { return context.WithValue(ctx, testKey{}, true) }

func isTest(ctx context.Context) bool { b, _ := ctx.Value(testKey{}).(bool); return b }

// ReleaseInstance ends the long-lived connections of an instance (deleted or no longer
// assigned) unless another instance uses the same one.
func ReleaseInstance(id int64) {
	mqttHub.mu.Lock()
	prefix := fmt.Sprintf("%d/", id)
	var stop []*mqttSub
	for owner, key := range mqttHub.owners {
		if strings.HasPrefix(owner, prefix) {
			delete(mqttHub.owners, owner)
			if s := mqttHub.unownedLocked(key); s != nil {
				stop = append(stop, s)
			}
		}
	}
	mqttHub.mu.Unlock()
	for _, s := range stop {
		s.stop()
	}
}

// unownedLocked removes the subscription key from the hub if no owner uses it any more and
// returns it for stopping.
func (h *mqttHubT) unownedLocked(key string) *mqttSub {
	for _, k := range h.owners {
		if k == key {
			return nil
		}
	}
	s := h.subs[key]
	delete(h.subs, key)
	return s
}

// release stops a subscription no instance owns (after a connection test).
func (h *mqttHubT) release(s *mqttSub) {
	h.mu.Lock()
	key := s.cfg.subscriptionKeyHash
	if h.subs[key] != s || h.unownedLocked(key) == nil {
		h.mu.Unlock()
		return
	}
	h.mu.Unlock()
	s.stop()
}

// get returns the subscription for cfg, starting it if needed. owner (may be empty) is the
// instance and request that polls it.
func (h *mqttHubT) get(cfg *mqttConfig, dial DialFunc, owner string) (*mqttSub, bool) {
	h.mu.Lock()
	var replaced *mqttSub
	defer func() {
		h.mu.Unlock()
		if replaced != nil {
			replaced.stop()
		}
	}()
	key := cfg.subscriptionKeyHash
	if owner != "" {
		if old, ok := h.owners[owner]; ok && old != key {
			h.owners[owner] = key
			replaced = h.unownedLocked(old) // the instance's configuration changed
		}
		h.owners[owner] = key
	}
	idle := max(3*cfg.interval, mqttMinIdle)
	if s, ok := h.subs[key]; ok && !s.stopped() {
		s.touch(idle)
		return s, false
	}
	if len(h.subs) >= mqttMaxSubs {
		// drop the subscription used least recently
		var oldest *mqttSub
		for _, s := range h.subs {
			if oldest == nil || s.used().Before(oldest.used()) {
				oldest = s
			}
		}
		oldest.stop()
		delete(h.subs, oldest.cfg.subscriptionKeyHash)
		for o, k := range h.owners {
			if k == oldest.cfg.subscriptionKeyHash {
				delete(h.owners, o)
			}
		}
	}
	s := &mqttSub{cfg: cfg, dial: dial, msgs: map[string]*mqttMessage{}, since: mqttNow(), done: make(chan struct{}), changed: make(chan struct{})}
	s.touch(idle)
	h.subs[cfg.subscriptionKeyHash] = s
	go s.run(h)
	return s, true
}

func (h *mqttHubT) remove(s *mqttSub) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.subs[s.cfg.subscriptionKeyHash] == s {
		delete(h.subs, s.cfg.subscriptionKeyHash)
	}
}

// closeAll ends all subscriptions (tests).
func (h *mqttHubT) closeAll() {
	h.mu.Lock()
	subs := h.subs
	h.subs = map[string]*mqttSub{}
	h.owners = map[string]string{}
	h.mu.Unlock()
	for _, s := range subs {
		s.stop()
	}
}

// mqttSub is one connection to a broker with its subscriptions and the last message per topic.
type mqttSub struct {
	cfg  *mqttConfig
	dial DialFunc

	mu        sync.Mutex
	msgs      map[string]*mqttMessage
	dropped   int // messages skipped: too large or too many topics
	connected bool
	attempts  int    // connection attempts that ended (successful sessions included)
	err       string // last connection error
	refused   string // topics the broker refused
	since     time.Time
	lastUsed  time.Time
	idle      time.Duration
	changed   chan struct{} // closed and replaced on every state change

	done     chan struct{}
	stopOnce sync.Once
}

func (s *mqttSub) touch(idle time.Duration) {
	s.mu.Lock()
	s.lastUsed, s.idle = mqttNow(), idle
	s.mu.Unlock()
}

func (s *mqttSub) used() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastUsed
}

func (s *mqttSub) stop() { s.stopOnce.Do(func() { close(s.done) }) }

func (s *mqttSub) stopped() bool {
	select {
	case <-s.done:
		return true
	default:
		return false
	}
}

// update changes the state under the lock and wakes up waiting polls.
func (s *mqttSub) update(fn func()) {
	s.mu.Lock()
	fn()
	close(s.changed)
	s.changed = make(chan struct{})
	s.mu.Unlock()
}

// mqttState is a copy of the subscription's state for one poll.
type mqttState struct {
	connected bool
	err       string
	refused   string
	since     time.Time
	dropped   int
	messages  map[string]*mqttMessage
}

func (s *mqttSub) state() mqttState {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := mqttState{connected: s.connected, err: s.err, refused: s.refused, since: s.since, dropped: s.dropped, messages: make(map[string]*mqttMessage, len(s.msgs))}
	for k, m := range s.msgs {
		st.messages[k] = m
	}
	return st
}

// wait returns the state for a poll. A new subscription is given a moment to connect and to
// receive the retained messages of its topics.
func (s *mqttSub) wait(ctx context.Context, created bool) mqttState {
	if !created {
		return s.state()
	}
	limit := time.NewTimer(5 * time.Second)
	defer limit.Stop()
	var settle <-chan time.Time
	for {
		s.mu.Lock()
		connected, attempts, ch := s.connected, s.attempts, s.changed
		s.mu.Unlock()
		if !connected && attempts > 0 {
			return s.state() // the first attempt failed
		}
		if connected && settle == nil {
			settle = time.After(500 * time.Millisecond) // retained messages arrive right after SUBACK
		}
		select {
		case <-ctx.Done():
			return s.state()
		case <-limit.C:
			return s.state()
		case <-settle:
			return s.state()
		case <-ch:
		}
	}
}

func (st mqttState) details(cfg *mqttConfig) []string {
	mode := "TCP"
	if cfg.tls {
		mode = "TLS"
	}
	state := "connected"
	if !st.connected {
		state = "not connected"
		if st.err != "" {
			state += " (" + st.err + ")"
		}
	}
	out := []string{fmt.Sprintf("broker %s (%s): %s, subscribed to %s", cfg.addr, mode, state, strings.Join(cfg.topics, ", "))}
	topics := make([]string, 0, len(st.messages))
	for t := range st.messages {
		topics = append(topics, t)
	}
	sort.Strings(topics)
	out = append(out, fmt.Sprintf("%d topics with a message", len(topics)))
	if st.dropped > 0 {
		out = append(out, fmt.Sprintf("%d messages skipped (larger than %d KB, or more than %d topics)", st.dropped, mqttMaxPayload>>10, mqttMaxMessages))
	}
	now := mqttNow()
	for i, t := range topics {
		if i == 20 {
			out = append(out, fmt.Sprintf("… %d more topics", len(topics)-20))
			break
		}
		m := st.messages[t]
		p := strings.TrimSpace(string(m.payload))
		if len(p) > 160 {
			p = p[:160] + "…"
		}
		flag := ""
		if m.unknownAge {
			flag = ", retained – sent earlier, age counted from subscribing"
		} else if m.retained {
			flag = ", retained"
		}
		out = append(out, fmt.Sprintf("%s (%s ago%s): %s", t, roundDuration(now.Sub(m.at)), flag, p))
	}
	return out
}

// run keeps the subscription connected until it is stopped or idle.
func (s *mqttSub) run(h *mqttHubT) {
	defer h.remove(s)
	backoff := 5 * time.Second
	for {
		start := time.Now()
		err := s.session()
		if s.stopped() {
			return
		}
		s.update(func() {
			s.connected = false
			s.attempts++
			if err != nil {
				s.err = err.Error()
			}
		})
		if time.Since(start) > time.Minute {
			backoff = 5 * time.Second
		}
		select {
		case <-s.done:
			return
		case <-time.After(backoff):
		}
		backoff = min(2*backoff, time.Minute)
		if s.isIdle() {
			s.stop()
			return
		}
	}
}

func (s *mqttSub) isIdle() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return mqttNow().Sub(s.lastUsed) > s.idle
}

// session connects, subscribes and reads messages until the connection ends.
func (s *mqttSub) session() error {
	cfg := s.cfg
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	dial := s.dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	conn, err := dial(ctx, "tcp", cfg.addr)
	if err != nil {
		if strings.Contains(err.Error(), "connection refused") {
			return fmt.Errorf("port closed (is the broker listening on %s?)", cfg.addr)
		}
		return err
	}
	if cfg.tls {
		tc := tls.Client(conn, &tls.Config{
			ServerName:         cfg.host,
			MinVersion:         tls.VersionTLS12,
			RootCAs:            cfg.rootCAs,
			Certificates:       cfg.clientCertificate,
			InsecureSkipVerify: cfg.insecure, //nolint:gosec // opt-in per instance for brokers with self-signed certificates
		})
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return fmt.Errorf("TLS: %w", err)
		}
		conn = tc
	}
	// unblock reads when the subscription is stopped
	sessionDone := make(chan struct{})
	defer close(sessionDone)
	var wmu sync.Mutex
	write := func(kind byte, body []byte) error {
		pkt, err := mqttPacket(kind, body)
		if err != nil {
			return err
		}
		wmu.Lock()
		defer wmu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		_, err = conn.Write(pkt)
		return err
	}
	go func() {
		select {
		case <-s.done:
			_ = write(14, nil) // DISCONNECT
			_ = conn.Close()
		case <-sessionDone:
			_ = conn.Close()
		}
	}()
	rd := bufio.NewReader(conn)

	if err := write(1, mqttConnectBody(mqttClientID(), cfg.username, cfg.password)); err != nil {
		return err
	}
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	kind, _, body, err := readMQTTPacket(rd)
	if err != nil {
		return fmt.Errorf("no answer to CONNECT: %w", mqttEOF(err))
	}
	if kind != 2 || len(body) != 2 {
		return fmt.Errorf("not an MQTT broker (answer type %d)", kind)
	}
	if body[1] != 0 {
		return mqttConnackError(body[1])
	}
	if err := write(8, mqttSubscribeBody(1, cfg.topics)); err != nil {
		return err
	}
	pinger := time.NewTicker(mqttKeepAlive / 2 * time.Second)
	defer pinger.Stop()
	go func() {
		for {
			select {
			case <-sessionDone:
				return
			case <-pinger.C:
				if s.isIdle() {
					s.stop()
					return
				}
				_ = write(12, nil) // PINGREQ
			}
		}
	}()
	for {
		_ = conn.SetReadDeadline(time.Now().Add(3 * mqttKeepAlive / 2 * time.Second))
		kind, flags, body, err := readMQTTPacket(rd)
		if err != nil {
			if s.stopped() {
				return nil
			}
			return fmt.Errorf("connection lost: %w", mqttEOF(err))
		}
		switch kind {
		case 9: // SUBACK
			if len(body) < 2 {
				return fmt.Errorf("invalid SUBACK")
			}
			var refused []string
			for i, code := range body[2:] {
				if code == 0x80 && i < len(cfg.topics) {
					refused = append(refused, cfg.topics[i])
				}
			}
			s.update(func() {
				s.connected, s.err, s.refused = true, "", ""
				if len(refused) > 0 {
					s.refused = "the broker refused the subscription to " + strings.Join(refused, ", ") + " (check the permissions of the user)"
				}
			})
			if len(refused) == len(cfg.topics) {
				return fmt.Errorf("the broker refused all subscriptions (check the permissions of the user)")
			}
		case 3: // PUBLISH
			if qos := (flags >> 1) & 3; qos != 0 {
				// subscribed with QoS 0, so the broker must not send more (it would expect an acknowledgement)
				return fmt.Errorf("broker sent a message with QoS %d to a QoS 0 subscription", qos)
			}
			if len(body) < 2 {
				return fmt.Errorf("invalid PUBLISH")
			}
			tl := int(binary.BigEndian.Uint16(body))
			if len(body) < 2+tl {
				return fmt.Errorf("invalid PUBLISH")
			}
			topic, payload := string(body[2:2+tl]), body[2+tl:]
			s.store(topic, payload, flags&1 == 1)
		case 13: // PINGRESP
		default:
			// nothing else is expected; ignore
		}
	}
}

func (s *mqttSub) store(topic string, payload []byte, retained bool) {
	s.update(func() {
		_, known := s.msgs[topic]
		if len(payload) > mqttMaxPayload || (!known && len(s.msgs) >= mqttMaxMessages) {
			s.dropped++
			return
		}
		if len(payload) == 0 {
			if retained {
				delete(s.msgs, topic) // a retained message was cleared
			}
			return // an empty message carries no value
		}
		msg := &mqttMessage{topic: topic, payload: append([]byte(nil), payload...), at: mqttNow(), retained: retained}
		if prev := s.msgs[topic]; retained && prev != nil && bytes.Equal(prev.payload, payload) {
			// after a reconnect the broker repeats the retained message: it is not news, keep its age
			msg.at, msg.unknownAge = prev.at, prev.unknownAge
		} else if retained && prev == nil {
			// a retained message on a new subscription may be old: its age counts from now
			msg.unknownAge = true
		}
		s.msgs[topic] = msg
	})
}

// ---------- packets ----------

// mqttPacket builds a packet of one of the kinds the client knows. It refuses every other kind,
// PUBLISH in particular, so the client cannot publish even if a caller asked for it.
func mqttPacket(kind byte, body []byte) ([]byte, error) {
	if _, ok := mqttPacketKinds[kind]; !ok {
		return nil, fmt.Errorf("MQTT packet type %d refused: Ironwatch only subscribes", kind)
	}
	first := kind << 4
	if kind == 8 {
		first |= 0x02 // SUBSCRIBE has the reserved flags 0010
	}
	out := []byte{first}
	n := len(body)
	for {
		b := byte(n % 128)
		n /= 128
		if n > 0 {
			b |= 0x80
		}
		out = append(out, b)
		if n == 0 {
			break
		}
	}
	return append(out, body...), nil
}

func mqttString(s string) []byte {
	out := []byte{byte(len(s) >> 8), byte(len(s))}
	return append(out, s...)
}

func mqttClientID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "ironwatch-" + hex.EncodeToString(b)
}

// mqttConnectBody: protocol MQTT 3.1.1, clean session, keep alive, optional user and password.
func mqttConnectBody(clientID, user, pass string) []byte {
	flags := byte(0x02) // clean session
	if user != "" {
		flags |= 0x80
		if pass != "" {
			flags |= 0x40
		}
	}
	out := append(mqttString("MQTT"), 0x04, flags, 0, mqttKeepAlive)
	out = append(out, mqttString(clientID)...)
	if user != "" {
		out = append(out, mqttString(user)...)
		if pass != "" {
			out = append(out, mqttString(pass)...)
		}
	}
	return out
}

// mqttSubscribeBody subscribes to the filters with QoS 0.
func mqttSubscribeBody(id uint16, topics []string) []byte {
	out := []byte{byte(id >> 8), byte(id)}
	for _, t := range topics {
		out = append(out, mqttString(t)...)
		out = append(out, 0)
	}
	return out
}

// readMQTTPacket reads one packet: type, flags and body.
func readMQTTPacket(r *bufio.Reader) (byte, byte, []byte, error) {
	first, err := r.ReadByte()
	if err != nil {
		return 0, 0, nil, err
	}
	n, mult := 0, 1
	for i := 0; ; i++ {
		b, err := r.ReadByte()
		if err != nil {
			return 0, 0, nil, err
		}
		n += int(b&0x7F) * mult
		if b&0x80 == 0 {
			break
		}
		if i == 3 {
			return 0, 0, nil, fmt.Errorf("invalid packet length")
		}
		mult *= 128
	}
	if n > mqttMaxPacket {
		return 0, 0, nil, fmt.Errorf("packet of %d bytes is too large", n)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return 0, 0, nil, err
	}
	return first >> 4, first & 0x0F, body, nil
}

func mqttEOF(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return fmt.Errorf("the broker closed the connection")
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return fmt.Errorf("timeout")
	}
	return err
}

func mqttConnackError(code byte) error {
	text := map[byte]string{
		1: "the broker does not accept MQTT 3.1.1",
		2: "client identifier rejected",
		3: "broker unavailable",
		4: "bad user name or password",
		5: "not authorized (check user, password or client certificate)",
	}[code]
	if text == "" {
		text = "code " + strconv.Itoa(int(code))
	}
	return fmt.Errorf("connection refused by the broker: %s", text)
}
