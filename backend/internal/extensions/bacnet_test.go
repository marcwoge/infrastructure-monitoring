// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"math"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"ironwatch/internal/netguard"
)

// bacnetSeen is one APDU the simulated device received: its PDU type and service.
type bacnetSeen struct {
	kind, service byte
	port          int // source port of the request
	dnet          int
	dadr          []byte
}

// fakeBACnet is a BACnet/IP device on a local UDP port. It answers Who-Is, ReadProperty and
// ReadPropertyMultiple from its object table and records every request; any other confirmed
// service is rejected (and recorded, so tests can prove the client never sends one).
type fakeBACnet struct {
	pc       *net.UDPConn
	instance uint32
	mu       sync.Mutex
	seen     []bacnetSeen
	// props[object id][property] = encoded application value(s)
	props map[uint32]map[uint32][]byte
	// behaviour
	noRPM  bool // reject ReadPropertyMultiple (unrecognized service)
	silent bool // never answer
	routed bool // answer as a device behind a router (SNET 5, SADR 0x17)
	// iamTo: send I-Am there (a broadcast to the BACnet port) instead of to the sender
	iamTo *net.UDPAddr
	// rpmWholeError: fail the whole ReadPropertyMultiple when one object is unknown
	rpmWholeError bool
}

func startBACnet(t *testing.T) *fakeBACnet {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeBACnet{pc: pc, instance: 260001, props: map[uint32]map[uint32][]byte{}}
	t.Cleanup(func() { _ = pc.Close() })
	go f.serve()
	return f
}

func (f *fakeBACnet) addr() string { return f.pc.LocalAddr().String() }

func (f *fakeBACnet) set(obj bacnetObject, prop uint32, value []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := objectID(obj)
	if f.props[id] == nil {
		f.props[id] = map[uint32][]byte{}
	}
	f.props[id][prop] = value
}

// configure changes the device's behaviour.
func (f *fakeBACnet) configure(fn func(f *fakeBACnet)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

func (f *fakeBACnet) requests() []bacnetSeen {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]bacnetSeen(nil), f.seen...)
}

// application values
func appReal(v float32) []byte {
	b := []byte{0x44, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(b[1:], math.Float32bits(v))
	return b
}
func appEnum(v byte) []byte     { return []byte{0x91, v} }
func appUnsigned(v byte) []byte { return []byte{0x21, v} }
func appBool(v bool) []byte {
	if v {
		return []byte{0x11}
	}
	return []byte{0x10}
}
func appString(s string) []byte {
	return append([]byte{0x75, byte(len(s) + 1), 0x00}, s...)
}

// appStatusFlags encodes status-flags (4 bits: in-alarm, fault, overridden, out-of-service).
func appStatusFlags(inAlarm, fault, overridden, oos bool) []byte {
	var b byte
	for i, on := range []bool{inAlarm, fault, overridden, oos} {
		if on {
			b |= 0x80 >> i
		}
	}
	return []byte{0x82, 0x04, b}
}

func (f *fakeBACnet) serve() {
	buf := make([]byte, 2048)
	for {
		n, from, err := f.pc.ReadFromUDP(buf)
		if err != nil {
			return
		}
		pkt := append([]byte(nil), buf[:n]...)
		// network header: note a destination network (routed request)
		if len(pkt) < 6 || pkt[0] != 0x81 {
			continue
		}
		seen := bacnetSeen{port: from.Port}
		ctrl := pkt[5]
		p := 6
		if ctrl&0x20 != 0 {
			seen.dnet = int(binary.BigEndian.Uint16(pkt[p:]))
			l := int(pkt[p+2])
			seen.dadr = append([]byte(nil), pkt[p+3:p+3+l]...)
			p += 3 + l + 1
		}
		apdu := pkt[p:]
		seen.kind = apdu[0] >> 4
		if seen.kind == 0 {
			seen.service = apdu[3]
		} else {
			seen.service = apdu[1]
		}
		f.mu.Lock()
		f.seen = append(f.seen, seen)
		silent, noRPM, routed, iamTo, rpmWholeError := f.silent, f.noRPM, f.routed, f.iamTo, f.rpmWholeError
		f.mu.Unlock()
		if silent {
			continue
		}
		var answer []byte
		switch {
		case seen.kind == 1 && seen.service == bacnetServiceWhoIs:
			lo, hi := -1, -1
			if len(apdu) > 2 {
				t1, n1, _ := readBACnetTag(apdu, 2)
				t2, _, _ := readBACnetTag(apdu, n1)
				lo, hi = int(uintOf(t1.data)), int(uintOf(t2.data))
			}
			if lo >= 0 && (int(f.instance) < lo || int(f.instance) > hi) {
				continue
			}
			answer = []byte{0x10, 0x00, 0xC4, 0, 0, 0, 0}
			binary.BigEndian.PutUint32(answer[3:], 8<<22|f.instance)
			answer = append(answer, 0x22, 0x05, 0xC4, 0x91, 0x03, 0x21, 0x2A) // max APDU 1476, segmentation none, vendor 42
		case seen.kind == 0 && seen.service == bacnetServiceReadProperty:
			answer = f.readProperty(apdu)
		case seen.kind == 0 && seen.service == bacnetServiceReadPropertyMultiple && !noRPM:
			answer = f.readMultiple(apdu)
			if rpmWholeError && bytes.Contains(answer, []byte{0x91, 31}) {
				answer = []byte{0x50, apdu[2], bacnetServiceReadPropertyMultiple, 0x91, 1, 0x91, 31} // object error, unknown object
			}
		case seen.kind == 0:
			answer = []byte{0x60, apdu[2], 9} // reject: unrecognized service
		default:
			continue
		}
		npdu := []byte{0x01, 0x00}
		if routed {
			npdu = []byte{0x01, 0x08, 0x00, 0x05, 0x01, 0x17}
		}
		out := bvlc(append(npdu, answer...), false)
		if seen.kind == 1 && iamTo != nil {
			from = iamTo
		}
		_, _ = f.pc.WriteToUDP(out, from)
	}
}

func (f *fakeBACnet) lookup(obj, prop uint32) ([]byte, uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if obj&0x3FFFFF == bacnetWildcard && obj>>22 == 8 {
		obj = 8<<22 | f.instance
	}
	props, ok := f.props[obj]
	if !ok {
		return nil, 31 // unknown object
	}
	v, ok := props[prop]
	if !ok {
		return nil, 32 // unknown property
	}
	return v, 0
}

func (f *fakeBACnet) readProperty(apdu []byte) []byte {
	invoke := apdu[2]
	t1, n1, _ := readBACnetTag(apdu, 4)
	t2, _, _ := readBACnetTag(apdu, n1)
	obj, prop := binary.BigEndian.Uint32(t1.data), uintOf(t2.data)
	v, code := f.lookup(obj, prop)
	if code != 0 {
		class := byte(1)
		if code == 32 {
			class = 2
		}
		return []byte{0x50, invoke, bacnetServiceReadProperty, 0x91, class, 0x91, byte(code)}
	}
	out := []byte{0x30, invoke, bacnetServiceReadProperty}
	if obj&0x3FFFFF == bacnetWildcard {
		obj = 8<<22 | f.instance
	}
	out = append(out, ctxObjectID(0, obj)...)
	out = append(out, ctxUnsigned(1, prop)...)
	out = append(out, openTag(3))
	out = append(out, v...)
	return append(out, closeTag(3))
}

func (f *fakeBACnet) readMultiple(apdu []byte) []byte {
	invoke := apdu[2]
	out := []byte{0x30, invoke, bacnetServiceReadPropertyMultiple}
	for p := 4; p < len(apdu); {
		t, next, err := readBACnetTag(apdu, p)
		if err != nil {
			return []byte{0x60, invoke, 4}
		}
		obj := binary.BigEndian.Uint32(t.data)
		_, next, _ = readBACnetTag(apdu, next) // opening 1
		answerObj := obj
		if obj&0x3FFFFF == bacnetWildcard {
			answerObj = 8<<22 | f.instance
		}
		out = append(out, ctxObjectID(0, answerObj)...)
		out = append(out, openTag(1))
		for {
			t, after, _ := readBACnetTag(apdu, next)
			next = after
			if t.close {
				break
			}
			prop := uintOf(t.data)
			out = append(out, ctxUnsigned(2, prop)...)
			if v, code := f.lookup(obj, prop); code == 0 {
				out = append(out, openTag(4))
				out = append(out, v...)
				out = append(out, closeTag(4))
			} else {
				class := byte(1)
				if code == 32 {
					class = 2
				}
				out = append(out, openTag(5), 0x91, class, 0x91, byte(code), closeTag(5))
			}
		}
		out = append(out, closeTag(1))
		p = next
	}
	return out
}

// coolingUnit fills the simulated device with the objects of a cooling unit.
func coolingUnit(f *fakeBACnet) {
	ai := func(i uint32) bacnetObject { return bacnetObject{typ: 0, instance: i} }
	av := func(i uint32) bacnetObject { return bacnetObject{typ: 2, instance: i} }
	bi := func(i uint32) bacnetObject { return bacnetObject{typ: 3, instance: i} }
	f.set(ai(1), 85, appReal(19.5))
	f.set(ai(1), 111, appStatusFlags(false, false, false, false))
	f.set(ai(2), 85, appReal(31.25))
	f.set(ai(2), 111, appStatusFlags(false, false, false, false))
	f.set(ai(3), 85, appReal(44))
	f.set(av(1), 85, appReal(18))
	f.set(bi(1), 85, appEnum(1))
	f.set(bi(2), 85, appEnum(0))
	f.set(bi(3), 85, appEnum(1))
	dev := bacnetObject{typ: 8, instance: f.instance}
	f.set(dev, 121, appString("Example Cooling"))
	f.set(dev, 70, appString("CRAC 40"))
	f.set(dev, 44, appString("2.1.7"))
	f.set(dev, 112, appEnum(0))
}

func coolingValues(addr string) Values {
	return Values{"address": addr, "device_instance": "", "supply_temp_object": "analog-input:1", "return_temp_object": "ai:2",
		"supply_setpoint_object": "analog-value:1", "return_setpoint_object": "", "humidity_object": "ai:3",
		"compressor_object": "binary-input:1", "alarm_object": "bi:2", "filter_object": "bi:3"}
}

func sampleValue(samples []Sample, name string, labels ...string) (float64, bool) {
	for _, s := range samples {
		if s.Name != name {
			continue
		}
		ok := true
		for i := 0; i+1 < len(labels); i += 2 {
			ok = ok && s.Labels[labels[i]] == labels[i+1]
		}
		if ok {
			return s.Value, true
		}
	}
	return 0, false
}

func TestBACnetCoolingPackage(t *testing.T) {
	f := startBACnet(t)
	coolingUnit(f)
	d := loadPackage(t, "bacnet-cooling.yaml")
	keys := map[string]bool{}
	for _, s := range d.Settings {
		keys[s.Key] = true
	}
	if !keys["address"] || !keys["device_instance"] {
		t.Fatalf("standard settings missing: %+v", d.Settings)
	}
	res := Poll(context.Background(), d, coolingValues(f.addr()))
	if !res.Up {
		t.Fatalf("down: %+v", res.Requests)
	}
	for _, r := range res.Requests {
		if r.Error != "" || r.Warning != "" {
			t.Errorf("request %s: %q %q", r.ID, r.Error, r.Warning)
		}
	}
	for _, c := range []struct {
		name string
		want float64
	}{
		{"cooling_supply_temperature_celsius", 19.5},
		{"cooling_return_temperature_celsius", 31.25},
		{"cooling_supply_setpoint_celsius", 18},
		{"cooling_humidity_percent", 44},
		{"cooling_compressor_running", 1},
		{"cooling_alarm_active", 0},
		{"cooling_filter_change_due", 1},
		{"cooling_supply_sensor_fault", 0},
		{"cooling_unit_system_status", 0},
	} {
		got, ok := sampleValue(res.Samples, c.name)
		if !ok || got != c.want {
			t.Errorf("%s = %v (found %v), want %v", c.name, got, ok, c.want)
		}
	}
	if _, ok := sampleValue(res.Samples, "cooling_return_setpoint_celsius"); ok {
		t.Error("an empty object setting must skip the read")
	}
	if _, ok := sampleValue(res.Samples, "cooling_unit_info", "vendor", "Example Cooling", "model", "CRAC 40", "firmware", "2.1.7"); !ok {
		t.Errorf("info metric missing: %+v", res.Samples)
	}
	// both requests in one ReadPropertyMultiple each; nothing but reads
	seen := f.requests()
	if len(seen) != 2 {
		t.Errorf("%d requests, want 2: %+v", len(seen), seen)
	}
	for _, s := range seen {
		if s.kind != 0 || s.service != bacnetServiceReadPropertyMultiple {
			t.Errorf("unexpected request %+v", s)
		}
	}
	// the test output lists every read with its type
	details := strings.Join(res.Requests[0].Details, "\n")
	for _, want := range []string{"supply_temp (analog-input:1 present-value) real = 19.5", "return_setpoint: skipped", "supply_temp_fault (analog-input:1 status-flags) bit string = 0"} {
		if !strings.Contains(details, want) {
			t.Errorf("details lack %q:\n%s", want, details)
		}
	}

	// a sensor fault and an alarm
	f.set(bacnetObject{typ: 0, instance: 1}, 111, appStatusFlags(true, true, false, false))
	f.set(bacnetObject{typ: 3, instance: 2}, 85, appEnum(1))
	res = Poll(context.Background(), d, coolingValues(f.addr()))
	if v, _ := sampleValue(res.Samples, "cooling_supply_sensor_fault"); v != 1 {
		t.Errorf("sensor fault = %v, want 1", v)
	}
	if v, _ := sampleValue(res.Samples, "cooling_alarm_active"); v != 1 {
		t.Errorf("alarm = %v, want 1", v)
	}
}

func TestBACnetFallbackToReadProperty(t *testing.T) {
	f := startBACnet(t)
	coolingUnit(f)
	f.configure(func(f *fakeBACnet) { f.noRPM = true })
	d := loadPackage(t, "bacnet-cooling.yaml")
	res := Poll(context.Background(), d, coolingValues(f.addr()))
	if !res.Up {
		t.Fatalf("down: %+v", res.Requests)
	}
	if v, _ := sampleValue(res.Samples, "cooling_supply_temperature_celsius"); v != 19.5 {
		t.Errorf("supply = %v", v)
	}
	if !strings.Contains(strings.Join(res.Requests[0].Details, "\n"), "ReadPropertyMultiple refused (rejected: unrecognized service)") {
		t.Errorf("fallback not reported: %v", res.Requests[0].Details)
	}
	rp := 0
	for _, s := range f.requests() {
		if s.service == bacnetServiceReadProperty {
			rp++
		}
	}
	if rp != 8+4 {
		t.Errorf("%d ReadProperty requests, want 12", rp)
	}
}

func TestBACnetProtocol(t *testing.T) {
	// ReadProperty analog-input:0 present-value, invoke id 1 (encoding as in the BACnet standard)
	c := &bacnetClient{}
	apdu, err := bacnetConfirmedAPDU(1, bacnetServiceReadProperty, append(ctxObjectID(0, 0), ctxUnsigned(1, 85)...))
	if err != nil {
		t.Fatal(err)
	}
	got := bvlc(c.npdu(true, apdu), false)
	want := []byte{0x81, 0x0A, 0x00, 0x11, 0x01, 0x04, 0x00, 0x05, 0x01, 0x0C, 0x0C, 0x00, 0x00, 0x00, 0x00, 0x19, 0x55}
	if !bytes.Equal(got, want) {
		t.Errorf("ReadProperty request\n got % X\nwant % X", got, want)
	}
	// routed: DNET 5, DADR 0x17, hop count 255
	c = &bacnetClient{dnet: 5, dadr: []byte{0x17}}
	if got := c.npdu(true, nil); !bytes.Equal(got, []byte{0x01, 0x24, 0x00, 0x05, 0x01, 0x17, 0xFF}) {
		t.Errorf("routed NPDU % X", got)
	}
	// answer: real 21.0
	ack := []byte{0x0C, 0x00, 0x00, 0x00, 0x00, 0x19, 0x55, 0x3E, 0x44, 0x41, 0xA8, 0x00, 0x00, 0x3F}
	p := 0
	for {
		tag, next, err := readBACnetTag(ack, p)
		if err != nil {
			t.Fatal(err)
		}
		if tag.open {
			v, _, err := readBACnetValues(ack, next, 3)
			if err != nil {
				t.Fatal(err)
			}
			if s, typ, _ := bacnetText(v.tag, nil); s != "21" || typ != "real" {
				t.Errorf("value %q %s", s, typ)
			}
			break
		}
		p = next
	}
	// value types
	bit := 1
	for _, c := range []struct {
		enc  []byte
		bit  *int
		want string
	}{
		{appBool(true), nil, "1"},
		{appUnsigned(200), nil, "200"},
		{[]byte{0x31, 0xFE}, nil, "-2"},
		{appEnum(3), nil, "3"},
		{[]byte{0x55, 0x08, 0x40, 0x2A, 0, 0, 0, 0, 0, 0}, nil, "13"},
		{appString("Zuluft"), nil, "Zuluft"},
		{[]byte{0x75, 0x05, 0x04, 0x00, 0xC4, 0x00, 0x6E}, nil, "Än"}, // UCS-2
		{appStatusFlags(true, false, true, false), nil, "5"},
		{appStatusFlags(false, true, false, false), &bit, "1"},
		{[]byte{0xC4, 0x00, 0x00, 0x00, 0x07}, nil, "analog-input:7"},
	} {
		tag, _, err := readBACnetTag(c.enc, 0)
		if err != nil {
			t.Fatalf("% X: %v", c.enc, err)
		}
		if s, _, err := bacnetText(tag, c.bit); err != nil || s != c.want {
			t.Errorf("% X = %q (%v), want %q", c.enc, s, err, c.want)
		}
	}
	if _, _, err := bacnetText(bacnetTag{num: 0}, nil); err != errNull {
		t.Errorf("null: %v", err)
	}
	// I-Am
	iam, err := parseIAm([]byte{0xC4, 0x02, 0x03, 0xF7, 0xA1, 0x22, 0x01, 0xE0, 0x91, 0x00, 0x21, 0x05})
	if err != nil || iam.instance != 260001 || iam.maxAPDU != 480 || iam.vendor != 5 {
		t.Errorf("I-Am %+v %v", iam, err)
	}
}

func TestBACnetReadOnly(t *testing.T) {
	// every service other than ReadProperty and ReadPropertyMultiple is refused by the encoder:
	// WriteProperty, WritePropertyMultiple, DeviceCommunicationControl, ReinitializeDevice,
	// SubscribeCOV, AtomicWriteFile, CreateObject, DeleteObject, AddListElement …
	for service := 0; service < 256; service++ {
		_, err := bacnetConfirmedAPDU(1, byte(service), nil)
		allowed := service == bacnetServiceReadProperty || service == bacnetServiceReadPropertyMultiple
		if allowed != (err == nil) {
			t.Errorf("service %d: err %v", service, err)
		}
	}
	// Who-Is is the only unconfirmed service, with or without range
	if got := bacnetWhoIsAPDU(-1, -1); !bytes.Equal(got, []byte{0x10, 0x08}) {
		t.Errorf("Who-Is % X", got)
	}
	if got := bacnetWhoIsAPDU(260001, 260001); !bytes.Equal(got, []byte{0x10, 0x08, 0x0B, 0x03, 0xF7, 0xA1, 0x1B, 0x03, 0xF7, 0xA1}) {
		t.Errorf("Who-Is range % X", got)
	}

	// against the simulated device: discovery and reads, nothing else
	f := startBACnet(t)
	coolingUnit(f)
	b := &BACnet{Target: f.addr(), Discover: "true", Device: "260001", Batch: 1, Reads: []BACnetRead{
		{Name: "supply", Object: "ai:1"}, {Name: "vendor", Object: "device", Property: "vendor-name"},
	}}
	res, err := bacnetPoll(context.Background(), b, Values{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.values["supply"] != "19.5" || res.values["vendor"] != "Example Cooling" {
		t.Errorf("values %v", res.values)
	}
	if !strings.Contains(strings.Join(res.details, "|"), "I-Am: device 260001 at "+f.addr()+", vendor 42, max APDU 1476") {
		t.Errorf("details %v", res.details)
	}
	for _, s := range f.requests() {
		if !(s.kind == 1 && s.service == bacnetServiceWhoIs) && !(s.kind == 0 && s.service == bacnetServiceReadProperty) {
			t.Errorf("unexpected request %+v", s)
		}
	}
	// discovery through a dial function (the guard on the server): unicast Who-Is on the connected socket
	b.Device = ""
	res, err = bacnetPoll(context.Background(), b, Values{}, (&net.Dialer{}).DialContext, nil)
	if err != nil || res.values["vendor"] != "Example Cooling" {
		t.Errorf("discover with dial: %v %v", res, err)
	}
	// another device instance does not answer
	b.Device = "17"
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if _, err := bacnetPoll(ctx, b, Values{}, nil, nil); err == nil || !strings.Contains(err.Error(), "no I-Am from device 17") {
		t.Errorf("discovery of a missing device: %v", err)
	}
}

func TestBACnetRouted(t *testing.T) {
	f := startBACnet(t)
	coolingUnit(f)
	f.configure(func(f *fakeBACnet) { f.routed = true })
	b := &BACnet{Target: f.addr(), Network: "5", MAC: "23", Reads: []BACnetRead{{Name: "supply", Object: "ai:1"}}}
	res, err := bacnetPoll(context.Background(), b, Values{}, nil, nil)
	if err != nil || res.values["supply"] != "19.5" {
		t.Fatalf("%v %v", res, err)
	}
	s := f.requests()[0]
	if s.dnet != 5 || !bytes.Equal(s.dadr, []byte{23}) {
		t.Errorf("request not routed: %+v", s)
	}
}

func TestBACnetErrors(t *testing.T) {
	f := startBACnet(t)
	coolingUnit(f)
	// unknown objects and properties are reported per read; the other values still arrive
	b := &BACnet{Target: f.addr(), Reads: []BACnetRead{
		{Name: "supply", Object: "ai:1"}, {Name: "missing", Object: "ai:99"}, {Name: "nounits", Object: "ai:1", Property: "units"},
	}}
	r := &Request{ID: "x", Format: "bacnet", BACnet: b, Metrics: []Metric{{Name: "a", Value: "supply"}, {Name: "b", Value: "missing", Optional: true}}}
	samples, rr := runBACnet(context.Background(), &Device{}, r, Values{}, nil)
	if len(samples) != 1 || rr.Error != "" || !strings.Contains(rr.Warning, "missing (analog-input:99 present-value): unknown object (object error)") ||
		!strings.Contains(rr.Warning, "nounits (analog-input:1 units): unknown property (property error)") {
		t.Errorf("samples %v, result %+v", samples, rr)
	}
	// the same with ReadProperty
	b.Batch = 1
	_, rr = runBACnet(context.Background(), &Device{}, r, Values{}, nil)
	if !strings.Contains(rr.Warning, "unknown object (object error)") {
		t.Errorf("ReadProperty errors: %+v", rr)
	}
	// no answer
	f.configure(func(f *fakeBACnet) { f.silent = true })
	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()
	_, rr = runBACnet(ctx, &Device{}, r, Values{}, nil)
	if !strings.Contains(rr.Error, "no answer") {
		t.Errorf("silent device: %+v", rr)
	}
	// invalid settings
	for _, tc := range []struct {
		b    BACnet
		want string
	}{
		{BACnet{Target: "", Reads: b.Reads}, "invalid BACnet device"},
		{BACnet{Target: f.addr(), Device: "x", Reads: b.Reads}, "invalid device instance"},
		{BACnet{Target: f.addr(), Network: "70000", Reads: b.Reads}, "invalid BACnet network"},
		{BACnet{Target: f.addr(), Network: "5", MAC: "zz", Reads: b.Reads}, "invalid address on network"},
	} {
		if _, err := bacnetPoll(context.Background(), &tc.b, Values{}, nil, nil); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%+v: %v, want %q", tc.b, err, tc.want)
		}
	}
	// an object setting with a typo
	b2 := &BACnet{Target: f.addr(), Reads: []BACnetRead{{Name: "v", Object: "{{obj}}"}}}
	res, err := bacnetPoll(context.Background(), b2, Values{"obj": "analog-imput:1"}, nil, nil)
	if err != nil || len(res.errors) != 1 || !strings.Contains(res.errors[0], "unknown object type") {
		t.Errorf("%+v %v", res, err)
	}
}

func TestBACnetGuard(t *testing.T) {
	f := startBACnet(t)
	coolingUnit(f)
	stack, _ := netguard.ParseSubnets(netguard.DefaultStackSubnet)
	g := netguard.New(stack...)
	d := loadPackage(t, "bacnet-cooling.yaml")
	res := PollWith(context.Background(), d, coolingValues(f.addr()), g.DialContext)
	if res.Up || !strings.Contains(res.Requests[0].Error, "not allowed") {
		t.Fatalf("expected blocked: %+v", res.Requests)
	}
	if len(f.requests()) != 0 {
		t.Error("the guard must block before anything is sent")
	}
	// an administrator exception lets it through
	if err := g.SetAllowed([]string{"127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	res = PollWith(context.Background(), d, coolingValues(f.addr()), g.DialContext)
	if !res.Up {
		t.Fatalf("allowed target: %+v", res.Requests)
	}
}

func TestBACnetValidation(t *testing.T) {
	base := `ironwatch: 1
id: bacnet-test
version: 1.0.0
name: BACnet test
device:
  class: network
  collect:
    requests:
      - id: dev
`
	ok := "        metrics: [{name: x_value, value: v}]"
	for _, tc := range []struct{ req, want string }{
		{"        bacnet: {reads: [{name: v, object: analog-input:1}]}\n" + ok, ""},
		{"        format: bacnet\n        bacnet: {target: \"{{address}}:47809\", device: 1234, batch: 1, discover: true, reads: [{name: v, object: ai:1, property: status-flags, bit: 1}]}\n" + ok, ""},
		{"        bacnet: {network: 5, mac: c0a80a32bac0, reads: [{name: v, object: msv:4, property: 87, index: 2}]}\n" + ok, ""},
		{"        bacnet: {device: \"{{device_instance}}\", discover: \"{{discover}}\", reads: [{name: v, object: \"{{obj}}\"}, {name: n, object: device, property: object-name}]}\n        metrics: [{name: x_value, value: v, labels: {name: n, kind: \"'supply'\"}}]", ""},
		// errors
		{"        bacnet: {reads: [{name: v, object: schedule:1}]}\n" + ok, "unknown object type"},
		{"        bacnet: {reads: [{name: v, object: analog-input}]}\n" + ok, "type:instance"},
		{"        bacnet: {reads: [{name: v, object: ai:5000000}]}\n" + ok, "instance 0 to 4194303"},
		{"        bacnet: {reads: [{name: v, object: ai:1, property: priority-level}]}\n" + ok, "unknown property"},
		{"        bacnet: {reads: [{name: v, object: ai:1, bit: 40}]}\n" + ok, "bit: 0 to 31"},
		{"        bacnet: {batch: 99, reads: [{name: v, object: ai:1}]}\n" + ok, "batch"},
		{"        bacnet: {mac: 5, reads: [{name: v, object: ai:1}]}\n" + ok, "mac: only with network"},
		{"        bacnet: {discover: maybe, reads: [{name: v, object: ai:1}]}\n" + ok, "discover"},
		{"        bacnet: {reads: []}\n" + ok, "reads: 1 to 200"},
		{"        bacnet: {reads: [{name: v, object: ai:1}]}\n        metrics: [{name: x_value, value: w}]", "not a read"},
		{"        bacnet: {reads: [{name: v, object: ai:1}]}\n        url: http://x\n" + ok, "not used with BACnet"},
		{"        format: json\n        url: http://x\n        bacnet: {reads: [{name: v, object: ai:1}]}\n" + ok, "only with format bacnet"},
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

// Devices that broadcast I-Am to the BACnet port instead of answering the sender's port are found:
// discovery listens on that port.
func TestBACnetDiscoveryBroadcastIAm(t *testing.T) {
	f := startBACnet(t)
	coolingUnit(f)
	// the simulated device holds its own port, so discovery listens on another free one here
	free, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := free.LocalAddr().(*net.UDPAddr).Port
	_ = free.Close()
	bacnetListenPort = func(string) string { return strconv.Itoa(port) }
	t.Cleanup(func() { bacnetListenPort = func(p string) string { return p } })
	f.configure(func(f *fakeBACnet) { f.iamTo = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port} })

	b := &BACnet{Target: f.addr(), Discover: "true", Device: "260001", Reads: []BACnetRead{{Name: "supply", Object: "ai:1"}}}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	res, err := bacnetPoll(ctx, b, Values{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.values["supply"] != "19.5" || !strings.Contains(strings.Join(res.details, "\n"), "I-Am: device 260001") {
		t.Errorf("%+v", res)
	}
	// the shared port only carries Who-Is; the reads come from a port of their own
	for _, s := range f.requests() {
		if (s.kind == 0) == (s.port == port) {
			t.Errorf("request %+v from port %d (discovery port %d)", s, s.port, port)
		}
	}
	// discoveries run one after the other, so concurrent polls do not steal each other's answers
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := bacnetPoll(ctx, b, Values{}, nil, nil)
			if err == nil && r.values["supply"] != "19.5" {
				err = fmt.Errorf("values %v", r.values)
			}
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Errorf("concurrent discovery: %v", err)
		}
	}
	// the port is taken by something that does not share it: discovery still works for devices
	// that answer the sender, and the test output says what is missed
	busy, err := net.ListenUDP("udp4", &net.UDPAddr{Port: port})
	if err != nil {
		t.Skip("port taken meanwhile")
	}
	defer busy.Close()
	f.configure(func(f *fakeBACnet) { f.iamTo = nil })
	res, err = bacnetPoll(ctx, b, Values{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.values["supply"] != "19.5" || !strings.Contains(res.details[0], "not available for discovery") {
		t.Errorf("%+v", res)
	}
}

// A device that fails the whole ReadPropertyMultiple for one unknown object: that batch is read
// property by property, later batches still use ReadPropertyMultiple.
func TestBACnetWholeRPMError(t *testing.T) {
	f := startBACnet(t)
	coolingUnit(f)
	f.configure(func(f *fakeBACnet) { f.rpmWholeError = true })
	b := &BACnet{Target: f.addr(), Batch: 2, Reads: []BACnetRead{
		{Name: "supply", Object: "ai:1"}, {Name: "missing", Object: "ai:99"}, {Name: "ret", Object: "ai:2"}, {Name: "hum", Object: "ai:3"},
	}}
	res, err := bacnetPoll(context.Background(), b, Values{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.values["supply"] != "19.5" || res.values["ret"] != "31.25" || res.values["hum"] != "44" {
		t.Errorf("values %v", res.values)
	}
	if len(res.errors) != 1 || !strings.Contains(res.errors[0], "missing (analog-input:99 present-value): unknown object") {
		t.Errorf("errors %v", res.errors)
	}
	if !strings.Contains(strings.Join(res.details, "\n"), "ReadPropertyMultiple failed (unknown object (object error)) – reading these 2 properties one by one") {
		t.Errorf("details %v", res.details)
	}
	var rpm, rp int
	for _, s := range f.requests() {
		switch s.service {
		case bacnetServiceReadPropertyMultiple:
			rpm++
		case bacnetServiceReadProperty:
			rp++
		}
	}
	if rpm != 2 || rp != 2 {
		t.Errorf("%d RPM and %d RP requests, want 2 and 2", rpm, rp)
	}
}

func TestBACnetBroadcastAddress(t *testing.T) {
	if !isBroadcast(net.IPv4bcast) {
		t.Error("255.255.255.255")
	}
	if isBroadcast(net.IPv4(192, 0, 2, 17)) || isBroadcast(net.ParseIP("2001:db8::1")) {
		t.Error("unicast taken for broadcast")
	}
	if !isBroadcast(net.IPv4(192, 0, 2, 255)) {
		t.Error("directed broadcast to a remote /24")
	}
	// the broadcast address of a subnet of this host, from its netmask
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok || n.IP.To4() == nil {
			continue
		}
		if ones, _ := n.Mask.Size(); ones == 0 || ones > 30 {
			continue
		}
		ip, mask := n.IP.To4(), n.Mask[len(n.Mask)-4:]
		b := net.IPv4(ip[0]|^mask[0], ip[1]|^mask[1], ip[2]|^mask[2], ip[3]|^mask[3])
		if !isBroadcast(b) {
			t.Errorf("%s of %s not recognised", b, n)
		}
		if isBroadcast(ip) {
			t.Errorf("own address %s taken for broadcast", ip)
		}
	}
}
