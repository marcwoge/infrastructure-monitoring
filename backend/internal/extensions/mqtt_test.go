// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ironwatch/internal/netguard"
)

// fakeBroker is a small MQTT 3.1.1 broker: it accepts one user, keeps retained messages, forwards
// published messages to subscribers and records the type of every packet a client sends, so tests
// can prove the client never publishes.
type fakeBroker struct {
	ln         net.Listener
	user, pass string
	deny       string // topic filter whose subscription is refused
	mu         sync.Mutex
	kinds      []byte
	retained   map[string][]byte
	clients    map[net.Conn][]string // subscribed filters
	connects   int
}

func startBroker(t *testing.T, tlsCfg *tls.Config) *fakeBroker {
	t.Helper()
	var ln net.Listener
	var err error
	if tlsCfg != nil {
		ln, err = tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	} else {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		t.Fatal(err)
	}
	b := &fakeBroker{ln: ln, retained: map[string][]byte{}, clients: map[net.Conn][]string{}}
	t.Cleanup(func() {
		mqttHub.closeAll()
		_ = ln.Close()
		b.mu.Lock()
		for c := range b.clients {
			_ = c.Close()
		}
		b.mu.Unlock()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go b.serve(c)
		}
	}()
	return b
}

func (b *fakeBroker) addr() string { return b.ln.Addr().String() }

func (b *fakeBroker) sent() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.kinds...)
}

func brokerPublish(topic string, payload []byte, retain bool) []byte {
	body := append(mqttString(topic), payload...)
	first := byte(0x30)
	if retain {
		first |= 1
	}
	out := []byte{first}
	n := len(body)
	for {
		x := byte(n % 128)
		n /= 128
		if n > 0 {
			x |= 0x80
		}
		out = append(out, x)
		if n == 0 {
			break
		}
	}
	return append(out, body...)
}

// publish stores a retained message and sends it to the subscribers.
func (b *fakeBroker) publish(topic, payload string, retain bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if retain {
		b.retained[topic] = []byte(payload)
	}
	for c, filters := range b.clients {
		for _, f := range filters {
			if mqttMatch(f, topic) {
				_, _ = c.Write(brokerPublish(topic, []byte(payload), false))
				break
			}
		}
	}
}

// dropClients closes all client connections (broker restart).
func (b *fakeBroker) dropClients() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for c := range b.clients {
		_ = c.Close()
		delete(b.clients, c)
	}
}

func (b *fakeBroker) serve(c net.Conn) {
	defer func() {
		_ = c.Close()
		b.mu.Lock()
		delete(b.clients, c)
		b.mu.Unlock()
	}()
	rd := bufio.NewReader(c)
	for {
		kind, _, body, err := readMQTTPacket(rd)
		if err != nil {
			return
		}
		b.mu.Lock()
		b.kinds = append(b.kinds, kind)
		b.mu.Unlock()
		switch kind {
		case 1: // CONNECT: protocol name, level, flags, keep alive, client id, user, password
			p := 2 + int(binary.BigEndian.Uint16(body))
			flags := body[p+1]
			p += 4
			str := func() string {
				l := int(binary.BigEndian.Uint16(body[p:]))
				s := string(body[p+2 : p+2+l])
				p += 2 + l
				return s
			}
			_ = str() // client id
			user, pass := "", ""
			if flags&0x80 != 0 {
				user = str()
			}
			if flags&0x40 != 0 {
				pass = str()
			}
			code := byte(0)
			b.mu.Lock()
			if b.user != "" && (user != b.user || pass != b.pass) {
				code = 4
			}
			b.mu.Unlock()
			_, _ = c.Write([]byte{0x20, 0x02, 0x00, code})
			if code != 0 {
				return
			}
			b.mu.Lock()
			b.connects++
			b.clients[c] = nil
			b.mu.Unlock()
		case 8: // SUBSCRIBE
			id := body[:2]
			var filters []string
			codes := []byte{}
			b.mu.Lock()
			deny := b.deny
			b.mu.Unlock()
			for p := 2; p < len(body); {
				l := int(binary.BigEndian.Uint16(body[p:]))
				f := string(body[p+2 : p+2+l])
				p += 3 + l
				if f == deny {
					codes = append(codes, 0x80)
					continue
				}
				filters = append(filters, f)
				codes = append(codes, 0)
			}
			b.mu.Lock()
			b.clients[c] = filters
			_, _ = c.Write(append([]byte{0x90, byte(2 + len(codes))}, append(id, codes...)...))
			for topic, payload := range b.retained {
				for _, f := range filters {
					if mqttMatch(f, topic) {
						_, _ = c.Write(brokerPublish(topic, payload, true))
						break
					}
				}
			}
			b.mu.Unlock()
		case 12: // PINGREQ
			_, _ = c.Write([]byte{0xD0, 0x00})
		case 14: // DISCONNECT
			return
		}
	}
}

// fakeMQTTClock sets the clock of message ages; the returned function moves it forward.
func fakeMQTTClock(t *testing.T, start time.Time) (advance func(time.Duration)) {
	var now atomic.Int64
	now.Store(start.UnixNano())
	clock := func() time.Time { return time.Unix(0, now.Load()) }
	mqttClock.Store(&clock)
	t.Cleanup(func() { mqttClock.Store(nil) })
	return func(d time.Duration) { now.Add(int64(d)) }
}

// configure changes the broker's behaviour.
func (b *fakeBroker) configure(fn func(b *fakeBroker)) {
	b.mu.Lock()
	defer b.mu.Unlock()
	fn(b)
}

func (b *fakeBroker) connections() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.connects
}

// pollUntil polls until ok accepts the result (messages arrive asynchronously).
func pollUntil(t *testing.T, d *Device, v Values, dial DialFunc, ok func(Result) bool) Result {
	t.Helper()
	var res Result
	for i := 0; i < 50; i++ {
		res = PollWith(context.Background(), d, v, dial)
		if ok(res) {
			return res
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("condition not reached: %+v", res)
	return res
}

func sensorValues(addr string) Values {
	return Values{"address": addr, "topic": "zigbee2mqtt/+", "stale_minutes": "90", "username": "ironwatch", "password": "secret", "tls": "false", "skip_tls_verify": "false"}
}

func TestMQTTSensorsPackage(t *testing.T) {
	b := startBroker(t, nil)
	b.configure(func(b *fakeBroker) { b.user, b.pass = "ironwatch", "secret" })
	b.publish("zigbee2mqtt/rack1", `{"temperature":23.4,"humidity":41,"battery":87,"linkquality":120}`, true)
	b.publish("zigbee2mqtt/door", `{"contact":true,"battery":99}`, true)
	b.publish("zigbee2mqtt/bridge/state", `{"state":"online"}`, true) // not below the filter
	b.publish("other/plain", `21.5`, true)
	advance := fakeMQTTClock(t, time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC))

	d := loadPackage(t, "mqtt-sensors.yaml")
	res := Poll(context.Background(), d, sensorValues(b.addr()))
	if !res.Up {
		t.Fatalf("down: %+v", res.Requests)
	}
	if res.Requests[0].Warning != "" {
		t.Errorf("warning: %s", res.Requests[0].Warning)
	}
	for _, c := range []struct {
		name, topic string
		want        float64
	}{
		{"mqtt_sensor_temperature_celsius", "zigbee2mqtt/rack1", 23.4},
		{"mqtt_sensor_humidity_percent", "zigbee2mqtt/rack1", 41},
		{"mqtt_sensor_battery_percent", "zigbee2mqtt/door", 99},
		{"mqtt_sensor_last_message_age_seconds", "zigbee2mqtt/rack1", 0},
		{"mqtt_sensor_stale", "zigbee2mqtt/door", 0},
	} {
		got, ok := sampleValue(res.Samples, c.name, "topic", c.topic)
		if !ok || got != c.want {
			t.Errorf("%s{%s} = %v (found %v), want %v", c.name, c.topic, got, ok, c.want)
		}
	}
	for _, s := range res.Samples {
		if !strings.HasPrefix(s.Labels["topic"], "zigbee2mqtt/") || strings.Contains(s.Labels["topic"], "bridge") {
			t.Errorf("sample of a topic outside the filter: %+v", s)
		}
	}
	if _, ok := sampleValue(res.Samples, "mqtt_sensor_temperature_celsius", "topic", "zigbee2mqtt/door"); ok {
		t.Error("the door sensor has no temperature")
	}
	details := strings.Join(res.Requests[0].Details, "\n")
	if !strings.Contains(details, "connected, subscribed to zigbee2mqtt/+") || !strings.Contains(details, `zigbee2mqtt/rack1 (0s ago, retained – sent earlier, age counted from subscribing): {"temperature":23.4`) {
		t.Errorf("details:\n%s", details)
	}

	// a new message arrives between two polls; the subscription stays (one connection)
	b.publish("zigbee2mqtt/rack1", `{"temperature":24.0,"humidity":40}`, false)
	pollUntil(t, d, sensorValues(b.addr()), nil, func(r Result) bool {
		v, _ := sampleValue(r.Samples, "mqtt_sensor_temperature_celsius", "topic", "zigbee2mqtt/rack1")
		return v == 24
	})
	if n := b.connections(); n != 1 {
		t.Errorf("%d connections, want 1", n)
	}

	// 2 hours later without messages: stale, values left out, age reported
	advance(2 * time.Hour)
	res = Poll(context.Background(), d, sensorValues(b.addr()))
	if v, _ := sampleValue(res.Samples, "mqtt_sensor_stale", "topic", "zigbee2mqtt/rack1"); v != 1 {
		t.Errorf("stale = %v, want 1", v)
	}
	if v, _ := sampleValue(res.Samples, "mqtt_sensor_last_message_age_seconds", "topic", "zigbee2mqtt/door"); v != 7200 {
		t.Errorf("age = %v, want 7200", v)
	}
	if _, ok := sampleValue(res.Samples, "mqtt_sensor_temperature_celsius", "topic", "zigbee2mqtt/rack1"); ok {
		t.Error("a stale sensor must not report its old temperature")
	}
	// every topic stale: the broker answers, but nothing publishes any more – the instance is down
	if res.Up || !strings.Contains(res.Requests[0].Error, "no message on zigbee2mqtt/+ for more than 1h30m0s") {
		t.Errorf("all topics stale: %+v", res.Requests)
	}

	// the client never published: only CONNECT, SUBSCRIBE, PINGREQ and DISCONNECT
	for _, k := range b.sent() {
		if _, ok := mqttPacketKinds[k]; !ok {
			t.Errorf("client sent packet type %d", k)
		}
	}
}

func TestMQTTReconnect(t *testing.T) {
	b := startBroker(t, nil)
	b.publish("sensors/a", `{"t": 1}`, true)
	d := mqttDevice(t, `topics: ["sensors/#"]`, `{name: x_t, value: t, labels: {topic: $topic}}`)
	v := Values{"address": b.addr()}
	pollUntil(t, d, v, nil, func(r Result) bool { _, ok := sampleValue(r.Samples, "x_t"); return ok })
	b.dropClients()
	res := pollUntil(t, d, v, nil, func(r Result) bool { return strings.Contains(r.Requests[0].Warning, "connection to the broker lost") })
	if !res.Up {
		t.Error("values from before the loss keep the instance up")
	}
	b.publish("sensors/a", `{"t": 2}`, true)
	// reconnects after 5 s
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		res = PollWith(context.Background(), d, v, nil)
		if val, _ := sampleValue(res.Samples, "x_t"); val == 2 && res.Requests[0].Warning == "" {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("no reconnect: %+v", res)
}

// mqttDevice builds a device with one MQTT request.
func mqttDevice(t *testing.T, mqtt, metrics string) *Device {
	t.Helper()
	m, err := Parse([]byte(`ironwatch: 1
id: mqtt-test
version: 1.0.0
name: MQTT test
device:
  class: service
  collect:
    requests:
      - id: sub
        mqtt: {` + mqtt + `}
        metrics: [` + metrics + `]
`))
	if err != nil {
		t.Fatal(err)
	}
	return m.Device
}

func TestMQTTPayloads(t *testing.T) {
	b := startBroker(t, nil)
	b.publish("tele/plug1/STATE", `ON`, true)
	b.publish("tele/plug1/SENSOR", `{"ENERGY":{"Power":42.5,"Total":12.3},"Time":"2026-11-30T12:00:00"}`, true)
	b.publish("shellies/ht1/sensor/temperature", `19.75`, true)
	d := mqttDevice(t, `topics: ["tele/+/SENSOR", "tele/+/STATE", "shellies/+/sensor/temperature"]`,
		`{name: x_power_watts, each: "tele/+/SENSOR", value: ENERGY.Power, labels: {device: $topic.1}},
		 {name: x_on, each: "tele/+/STATE", value: ".", map: {"ON": 1, "OFF": 0}, labels: {device: $topic.1}},
		 {name: x_temperature, each: "shellies/#", value: ".", labels: {device: $topic.-3}}`)
	res := pollUntil(t, d, Values{"address": b.addr()}, nil, func(r Result) bool { return len(r.Samples) == 3 })
	for _, c := range []struct {
		name, device string
		want         float64
	}{{"x_power_watts", "plug1", 42.5}, {"x_on", "plug1", 1}, {"x_temperature", "ht1", 19.75}} {
		if v, ok := sampleValue(res.Samples, c.name, "device", c.device); !ok || v != c.want {
			t.Errorf("%s = %v (%v), want %v: %+v", c.name, v, ok, c.want, res.Samples)
		}
	}
	if res.Requests[0].Warning != "" {
		t.Errorf("warning %q", res.Requests[0].Warning)
	}
}

func TestMQTTErrors(t *testing.T) {
	b := startBroker(t, nil)
	b.configure(func(b *fakeBroker) { b.user, b.pass = "ironwatch", "secret" })
	d := loadPackage(t, "mqtt-sensors.yaml")
	v := sensorValues(b.addr())
	v["password"] = "wrong"
	res := Poll(context.Background(), d, v)
	if res.Up || !strings.Contains(res.Requests[0].Error, "bad user name or password") {
		t.Errorf("wrong password: %+v", res.Requests)
	}
	// nothing listening
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := ln.Addr().String()
	_ = ln.Close()
	res = Poll(context.Background(), d, sensorValues(closed))
	if res.Up || !strings.Contains(res.Requests[0].Error, "port closed") {
		t.Errorf("closed port: %+v", res.Requests)
	}
	// a refused subscription
	b2 := startBroker(t, nil)
	b2.configure(func(b *fakeBroker) { b.deny = "denied/#" })
	d2 := mqttDevice(t, `topics: ["denied/#", "ok/#"]`, `{name: x_v, value: v, optional: true}`)
	res = Poll(context.Background(), d2, Values{"address": b2.addr()})
	if !strings.Contains(res.Requests[0].Warning, "refused the subscription to denied/#") {
		t.Errorf("refused: %+v", res.Requests)
	}
	// no message for longer than stale: down
	advance := fakeMQTTClock(t, time.Now())
	d3 := mqttDevice(t, `topics: ["quiet/#"], stale: 1m`, `{name: x_v, value: v}`)
	res = Poll(context.Background(), d3, Values{"address": b2.addr()})
	if !res.Up || !strings.Contains(res.Requests[0].Warning, "no message yet on quiet/#") {
		t.Errorf("just subscribed: %+v", res.Requests)
	}
	advance(2 * time.Minute)
	res = Poll(context.Background(), d3, Values{"address": b2.addr()})
	if res.Up || !strings.Contains(res.Requests[0].Error, "no message yet on quiet/# (subscribed for 2m0s") {
		t.Errorf("never a message: %+v", res.Requests)
	}
	// invalid configuration
	for _, tc := range []struct {
		v    Values
		want string
	}{
		{Values{"address": "", "topic": "a/#"}, "invalid MQTT broker"},
		{Values{"address": b.addr(), "topic": "a/#/b"}, "# only as the last level"},
		{Values{"address": b.addr(), "topic": "a/#", "password": "x"}, "a password needs a user name"},
		{Values{"address": b.addr(), "topic": "a/#", "client_cert": "x", "client_key": "y", "tls": "true"}, "client certificate or key invalid"},
		{Values{"address": b.addr(), "topic": "a/#", "ca": "x"}, "needs TLS"},
		{Values{"address": b.addr(), "topic": "a/#", "stale_minutes": "abc"}, "stale"},
	} {
		res := Poll(context.Background(), d, tc.v)
		if res.Up || !strings.Contains(res.Requests[0].Error, tc.want) {
			t.Errorf("%v: %+v, want %q", tc.v, res.Requests, tc.want)
		}
	}
}

func TestMQTTReadOnly(t *testing.T) {
	// the encoder refuses every packet type other than CONNECT, SUBSCRIBE, PINGREQ and DISCONNECT –
	// PUBLISH (3) and the acknowledgements of a publish (4–7) in particular
	for kind := 0; kind < 16; kind++ {
		_, err := mqttPacket(byte(kind), nil)
		_, allowed := mqttPacketKinds[byte(kind)]
		if allowed != (err == nil) {
			t.Errorf("packet type %d: %v", kind, err)
		}
	}
	pkt, _ := mqttPacket(8, mqttSubscribeBody(1, []string{"a/#"}))
	if string(pkt) != "\x82\x08\x00\x01\x00\x03a/#\x00" {
		t.Errorf("SUBSCRIBE % X", pkt)
	}
	pkt, _ = mqttPacket(1, mqttConnectBody("c", "u", "p"))
	if string(pkt) != "\x10\x13\x00\x04MQTT\x04\xC2\x00\x3C\x00\x01c\x00\x01u\x00\x01p" {
		t.Errorf("CONNECT % X", pkt)
	}
	// a broker that sends QoS 1 (it would expect an acknowledgement) ends the session
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		rd := bufio.NewReader(c)
		var kinds []byte
		for {
			kind, _, _, err := readMQTTPacket(rd)
			if err != nil {
				got <- kinds
				return
			}
			kinds = append(kinds, kind)
			switch kind {
			case 1:
				_, _ = c.Write([]byte{0x20, 0x02, 0x00, 0x00})
			case 8:
				_, _ = c.Write([]byte{0x90, 0x03, 0x00, 0x01, 0x00})
				_, _ = c.Write([]byte{0x32, 0x07, 0x00, 0x01, 'q', 0x00, 0x09, '4', '2'}) // QoS 1, id 9
			}
		}
	}()
	t.Cleanup(mqttHub.closeAll)
	d := mqttDevice(t, `topics: ["q"]`, `{name: x_v, value: "."}`)
	res := Poll(context.Background(), d, Values{"address": ln.Addr().String()})
	if res.Up || !strings.Contains(res.Requests[0].Error, "QoS 1") {
		t.Errorf("QoS 1: %+v", res.Requests)
	}
	select {
	case kinds := <-got:
		if string(kinds) != "\x01\x08" {
			t.Errorf("client sent % X, want CONNECT and SUBSCRIBE only (no PUBACK)", kinds)
		}
	case <-time.After(5 * time.Second):
		t.Error("the client did not end the session")
	}
}

// testPKI creates a CA with a server certificate for 127.0.0.1 and a client certificate.
func testPKI(t *testing.T) (caPEM string, server tls.Certificate, clientCert, clientKey string, pool *x509.CertPool) {
	t.Helper()
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	caKey := key()
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	pool = x509.NewCertPool()
	pool.AddCert(ca)
	issue := func(serial int64, cn string, usage x509.ExtKeyUsage, ip net.IP) ([]byte, *ecdsa.PrivateKey) {
		k := key()
		tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour),
			NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{usage}, KeyUsage: x509.KeyUsageDigitalSignature}
		if ip != nil {
			tpl.IPAddresses = []net.IP{ip}
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, ca, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return der, k
	}
	pemOf := func(typ string, b []byte) string { return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b})) }
	srvDER, srvKey := issue(2, "broker", x509.ExtKeyUsageServerAuth, net.IPv4(127, 0, 0, 1))
	srvKeyDER, _ := x509.MarshalECPrivateKey(srvKey)
	server, err = tls.X509KeyPair([]byte(pemOf("CERTIFICATE", srvDER)), []byte(pemOf("EC PRIVATE KEY", srvKeyDER)))
	if err != nil {
		t.Fatal(err)
	}
	cliDER, cliKey := issue(3, "ironwatch", x509.ExtKeyUsageClientAuth, nil)
	cliKeyDER, _ := x509.MarshalECPrivateKey(cliKey)
	return pemOf("CERTIFICATE", caDER), server, pemOf("CERTIFICATE", cliDER), pemOf("EC PRIVATE KEY", cliKeyDER), pool
}

func TestMQTTTLSClientCertificate(t *testing.T) {
	caPEM, server, cert, key, pool := testPKI(t)
	b := startBroker(t, &tls.Config{Certificates: []tls.Certificate{server}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS12})
	b.publish("zigbee2mqtt/lab", `{"temperature":21}`, true)
	d := loadPackage(t, "mqtt-sensors.yaml")
	v := sensorValues(b.addr())
	v["username"], v["password"] = "", ""
	v["tls"] = "true"
	// pasted into single-line fields: line breaks became spaces
	oneLine := func(s string) string { return strings.Join(strings.Fields(s), " ") }
	v["ca"], v["client_cert"], v["client_key"] = oneLine(caPEM), oneLine(cert), oneLine(key)
	res := Poll(context.Background(), d, v)
	if got, ok := sampleValue(res.Samples, "mqtt_sensor_temperature_celsius", "topic", "zigbee2mqtt/lab"); !ok || got != 21 {
		t.Fatalf("over TLS with client certificate: %+v %+v", res.Requests, res.Samples)
	}
	// without the client certificate the broker refuses the handshake
	v["client_cert"], v["client_key"] = "", ""
	res = Poll(context.Background(), d, v)
	if res.Up {
		t.Errorf("without client certificate: %+v", res.Requests)
	}
	// without the CA the broker's certificate is not trusted
	v["ca"] = ""
	v["client_cert"], v["client_key"] = cert, key
	res = Poll(context.Background(), d, v)
	if res.Up || !strings.Contains(res.Requests[0].Error, "certificate") {
		t.Errorf("unknown CA: %+v", res.Requests)
	}
}

func TestMQTTGuardAndCredentials(t *testing.T) {
	b := startBroker(t, nil)
	b.publish("zigbee2mqtt/x", `{"temperature":21}`, true)
	stack, _ := netguard.ParseSubnets(netguard.DefaultStackSubnet)
	g := netguard.New(stack...)
	d := loadPackage(t, "mqtt-sensors.yaml")
	res := PollWith(context.Background(), d, sensorValues(b.addr()), g.DialContext)
	if res.Up || !strings.Contains(res.Requests[0].Error, "not allowed") {
		t.Fatalf("expected blocked: %+v", res.Requests)
	}
	if len(b.sent()) != 0 {
		t.Error("the guard must block before anything is sent")
	}
	// password settings may only go to the instance's own address
	_, err := Parse([]byte(`ironwatch: 1
id: mqtt-leak
version: 1.0.0
name: leak
device:
  class: service
  settings: [{key: pw, type: password, label: pw}]
  collect:
    requests:
      - id: sub
        mqtt: {target: "broker.example.org", username: u, password: "{{pw}}", topics: [a]}
        metrics: [{name: x_v, value: "."}]
`))
	if err == nil || !strings.Contains(err.Error(), "must go to the instance's own address") {
		t.Errorf("credentials to a fixed host: %v", err)
	}
}

func TestMQTTMatch(t *testing.T) {
	for _, c := range []struct {
		filter, topic string
		want          bool
	}{
		{"a/b", "a/b", true}, {"a/+", "a/b", true}, {"a/+", "a/b/c", false}, {"a/#", "a", true},
		{"a/#", "a/b/c", true}, {"#", "a/b", true}, {"+/b", "a/b", true}, {"#", "$SYS/broker", false},
		{"$SYS/#", "$SYS/broker", true}, {"a/+/c", "a/x/c", true}, {"a/+/c", "a/x/d", false}, {"a", "a/b", false},
	} {
		if got := mqttMatch(c.filter, c.topic); got != c.want {
			t.Errorf("%q ~ %q = %v", c.filter, c.topic, got)
		}
	}
	if got := string(normalizePEM("-----BEGIN CERTIFICATE----- AAAA BBBB -----END CERTIFICATE-----")); got != "-----BEGIN CERTIFICATE-----\nAAAA\nBBBB\n-----END CERTIFICATE-----" {
		t.Errorf("PEM %q", got)
	}
}

func TestMQTTValidation(t *testing.T) {
	base := `ironwatch: 1
id: mqtt-test
version: 1.0.0
name: MQTT test
device:
  class: service
  collect:
    requests:
      - id: dev
`
	ok := "        metrics: [{name: x_value, value: v}]"
	for _, tc := range []struct{ req, want string }{
		{"        mqtt: {topics: [a/b]}\n" + ok, ""},
		{"        format: mqtt\n        insecureTLS: true\n        mqtt: {target: \"{{address}}:8884\", tls: true, stale: 30, topics: [\"a/+/c\", \"x/#\", \"{{topic}}\"]}\n        metrics: [{name: x_value, each: a/+/c, value: \"$age\", labels: {t: $topic}}]", ""},
		// errors
		{"        mqtt: {topics: []}\n" + ok, "topics: 1 to 32"},
		{"        mqtt: {topics: [a/#/b]}\n" + ok, "# only as the last level"},
		{"        mqtt: {topics: [a/b+]}\n" + ok, "+ only as a whole level"},
		{"        mqtt: {topics: [a], stale: 1s}\n" + ok, "stale: 10s to 7 days"},
		{"        mqtt: {topics: [a], tls: maybe}\n" + ok, "tls"},
		{"        mqtt: {topics: [a], clientCert: x}\n" + ok, "clientCert and clientKey only together"},
		{"        mqtt: {topics: [a]}\n        metrics: [{name: x_value, each: \"a/#/b\", value: v}]", "each: # only"},
		{"        mqtt: {topics: [a]}\n        metrics: [{name: x_value, oid: 1.3.6}]", "not used with MQTT"},
		{"        mqtt: {topics: [a]}\n        url: http://x\n" + ok, "not used with MQTT"},
		{"        format: json\n        url: http://x\n        mqtt: {topics: [a]}\n" + ok, "only with format mqtt"},
	} {
		_, err := Parse([]byte(base + tc.req))
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s\nunexpected error: %v", tc.req, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s\nerror %v, want %q", tc.req, err, tc.want)
		}
	}
}

// The age of a message: retained messages repeated after a reconnect keep their age, retained
// messages on a new subscription count from subscribing, empty messages carry no value.
func TestMQTTMessageAge(t *testing.T) {
	t0 := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	advance := fakeMQTTClock(t, t0)
	s := &mqttSub{msgs: map[string]*mqttMessage{}, changed: make(chan struct{})}
	s.store("a", []byte("21"), true)
	if m := s.msgs["a"]; !m.at.Equal(t0) || !m.unknownAge {
		t.Errorf("first retained message: %+v", m)
	}
	advance(2 * time.Hour)
	s.store("a", []byte("21"), true) // the broker repeats it after a reconnect
	if m := s.msgs["a"]; !m.at.Equal(t0) || !m.unknownAge {
		t.Errorf("repeated retained message must keep its age: %+v", m)
	}
	s.store("a", []byte("22"), true) // changed while the connection was down
	if m := s.msgs["a"]; !m.at.Equal(t0.Add(2*time.Hour)) || m.unknownAge {
		t.Errorf("new retained value: %+v", m)
	}
	advance(time.Minute)
	s.store("a", []byte("22"), false) // a live message with the same value is news
	if m := s.msgs["a"]; !m.at.Equal(t0.Add(2*time.Hour + time.Minute)) {
		t.Errorf("live message: %+v", m)
	}
	s.store("a", nil, false)
	if m := s.msgs["a"]; string(m.payload) != "22" {
		t.Errorf("an empty message replaced the value: %+v", m)
	}
	s.store("a", nil, true)
	if _, ok := s.msgs["a"]; ok {
		t.Error("an empty retained message clears the topic")
	}
}

func hubSize() int {
	mqttHub.mu.Lock()
	defer mqttHub.mu.Unlock()
	return len(mqttHub.subs)
}

func (b *fakeBroker) disconnects() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for _, k := range b.kinds {
		if k == 14 {
			n++
		}
	}
	return n
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if ok() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timeout: %s", what)
}

// Subscriptions end with a connection test, a changed configuration and a deleted instance.
func TestMQTTSubscriptionLifecycle(t *testing.T) {
	b := startBroker(t, nil)
	b.publish("a/x", `{"v": 1}`, true)
	b.publish("b/x", `{"v": 2}`, true)
	d := mqttDevice(t, `topics: ["{{topic}}"]`, `{name: x_v, value: v}`)

	// a connection test closes what it opened
	res := PollWith(WithTest(context.Background()), d, Values{"address": b.addr(), "topic": "a/#"}, nil)
	if v, _ := sampleValue(res.Samples, "x_v"); v != 1 {
		t.Fatalf("test poll: %+v", res)
	}
	if hubSize() != 0 {
		t.Error("the test left its subscription open")
	}
	waitFor(t, "DISCONNECT after the test", func() bool { return b.disconnects() == 1 })

	// an instance keeps its subscription; a test with the same settings shares and keeps it
	ctx := WithInstance(context.Background(), 7)
	PollWith(ctx, d, Values{"address": b.addr(), "topic": "a/#"}, nil)
	PollWith(WithTest(context.Background()), d, Values{"address": b.addr(), "topic": "a/#"}, nil)
	if hubSize() != 1 || b.disconnects() != 1 {
		t.Errorf("instance subscription: %d open, %d disconnects", hubSize(), b.disconnects())
	}

	// changed settings replace the old subscription at once
	res = PollWith(ctx, d, Values{"address": b.addr(), "topic": "b/#"}, nil)
	if v, _ := sampleValue(res.Samples, "x_v"); v != 2 || hubSize() != 1 {
		t.Errorf("reconfigured: %d open, %+v", hubSize(), res.Samples)
	}
	waitFor(t, "DISCONNECT of the old subscription", func() bool { return b.disconnects() == 2 })

	// a subscription two instances share ends with the last of them
	PollWith(WithInstance(context.Background(), 8), d, Values{"address": b.addr(), "topic": "b/#"}, nil)
	ReleaseInstance(7)
	if hubSize() != 1 {
		t.Error("released although instance 8 still uses it")
	}
	ReleaseInstance(8)
	if hubSize() != 0 {
		t.Error("deleted instances left the subscription open")
	}
	waitFor(t, "DISCONNECT after deleting", func() bool { return b.disconnects() == 3 })
}

// The stale rule works from history: a sensor that went quiet before a restart (no current series)
// still fires; nothing fires while the broker is unreachable.
func TestMQTTStaleAlertVictoriaMetrics(t *testing.T) {
	vm := os.Getenv("IRONWATCH_TEST_VM")
	if vm == "" {
		t.Skip("IRONWATCH_TEST_VM not set")
	}
	d := loadPackage(t, "mqtt-sensors.yaml")
	var rule Alert
	for _, a := range d.Alerts {
		if a.ID == "sensor_stale" {
			rule = a
		}
	}
	host := "mqtt-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	topic := func(name string) map[string]string { return map[string]string{"topic": "zigbee2mqtt/" + name} }
	// three hours ago both sensors and a lamp reported; now only "fresh" does
	importSamplesAt(t, vm, host, []Sample{
		{Name: "mqtt_sensor_temperature_celsius", Labels: topic("dead"), Value: 21},
		{Name: "mqtt_sensor_humidity_percent", Labels: topic("fresh"), Value: 40},
		{Name: "mqtt_sensor_last_message_age_seconds", Labels: topic("lamp"), Value: 0},
	}, time.Now().Add(-3*time.Hour))
	importSamples(t, vm, host, []Sample{
		{Name: "mqtt_sensor_humidity_percent", Labels: topic("fresh"), Value: 41},
		{Name: "mqtt_sensor_stale_after_seconds", Labels: topic("fresh"), Value: 5400},
		{Name: "up", Labels: map[string]string{"extension": "mqtt-sensors"}, Value: 1},
	})
	if got := evalAlert(t, vm, host, rule); strings.Join(got, ",") != "zigbee2mqtt/dead" {
		t.Errorf("firing for %v, want zigbee2mqtt/dead", got)
	}
	for _, f := range d.Views.Facts {
		vmQueryOK(t, vm, f.Query)
	}
	// broker unreachable: no stale alerts on top of "System unreachable"
	importSamples(t, vm, host, []Sample{{Name: "up", Labels: map[string]string{"extension": "mqtt-sensors"}, Value: 0}})
	time.Sleep(time.Second)
	if got := evalAlert(t, vm, host, rule); len(got) != 0 {
		t.Errorf("firing while the broker is down: %v", got)
	}
	// a deleted, disabled or renamed instance: only history, no current series
	gone := host + "-gone"
	importSamplesAt(t, vm, gone, []Sample{
		{Name: "mqtt_sensor_temperature_celsius", Labels: topic("dead"), Value: 21},
		{Name: "mqtt_sensor_stale_after_seconds", Labels: topic("dead"), Value: 5400},
		{Name: "up", Labels: map[string]string{"extension": "mqtt-sensors"}, Value: 1},
	}, time.Now().Add(-3*time.Hour))
	if got := evalAlert(t, vm, gone, rule); len(got) != 0 {
		t.Errorf("firing for a removed instance: %v", got)
	}
}
