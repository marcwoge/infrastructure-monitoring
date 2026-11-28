// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

import (
	"context"
	"encoding/binary"
	"io"
	"math"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"ironwatch/internal/netguard"
)

// modbusReq is a request the fake server received.
type modbusReq struct {
	unit, fc   byte
	start, qty int
}

// fakeModbus is a small Modbus TCP server: it answers the read functions 1 to 4 from its
// tables and records every request. Any other function code is answered with exception 1
// and recorded as well, so tests can prove the client never sends one.
type fakeModbus struct {
	ln       net.Listener
	mu       sync.Mutex
	reqs     []modbusReq
	unit     byte
	coils    map[int]bool
	discrete map[int]bool
	holding  map[int]uint16
	input    map[int]uint16
	// behaviour for error tests
	exception byte // answer every request with this exception code
	wrongTID  bool // answer with another transaction id
	wrongUnit bool // answer from another unit
	silent    bool // never answer
	hangUp    bool // close the connection instead of answering
}

func startModbus(t *testing.T) *fakeModbus {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeModbus{ln: ln, unit: 1, coils: map[int]bool{}, discrete: map[int]bool{}, holding: map[int]uint16{}, input: map[int]uint16{}}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return f
}

func (f *fakeModbus) addr() string { return f.ln.Addr().String() }

func (f *fakeModbus) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	for {
		var hdr [7]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		body := make([]byte, int(binary.BigEndian.Uint16(hdr[4:]))-1)
		if _, err := io.ReadFull(c, body); err != nil || len(body) < 1 {
			return
		}
		f.mu.Lock()
		req := modbusReq{unit: hdr[6], fc: body[0]}
		if len(body) >= 5 {
			req.start, req.qty = int(binary.BigEndian.Uint16(body[1:])), int(binary.BigEndian.Uint16(body[3:]))
		}
		f.reqs = append(f.reqs, req)
		pdu := f.answer(req)
		tid, unit := binary.BigEndian.Uint16(hdr[0:]), hdr[6]
		if f.wrongTID {
			tid++
		}
		if f.wrongUnit {
			unit++
		}
		silent, hangUp := f.silent, f.hangUp
		f.mu.Unlock()
		if hangUp {
			return
		}
		if silent {
			continue
		}
		out := make([]byte, 7, 7+len(pdu))
		binary.BigEndian.PutUint16(out[0:], tid)
		binary.BigEndian.PutUint16(out[4:], uint16(1+len(pdu)))
		out[6] = unit
		if _, err := c.Write(append(out, pdu...)); err != nil {
			return
		}
	}
}

// answer builds the response PDU (f.mu held).
func (f *fakeModbus) answer(r modbusReq) []byte {
	if f.exception != 0 {
		return []byte{r.fc | 0x80, f.exception}
	}
	switch r.fc {
	case 1, 2:
		table := f.coils
		if r.fc == 2 {
			table = f.discrete
		}
		data := make([]byte, (r.qty+7)/8)
		for i := 0; i < r.qty; i++ {
			if table[r.start+i] {
				data[i/8] |= 1 << (i % 8)
			}
		}
		return append([]byte{r.fc, byte(len(data))}, data...)
	case 3, 4:
		table := f.holding
		if r.fc == 4 {
			table = f.input
		}
		data := make([]byte, 2*r.qty)
		for i := 0; i < r.qty; i++ {
			v, ok := table[r.start+i]
			if !ok {
				return []byte{r.fc | 0x80, 2} // like real devices: unmapped address
			}
			binary.BigEndian.PutUint16(data[2*i:], v)
		}
		return append([]byte{r.fc, byte(len(data))}, data...)
	}
	return []byte{r.fc | 0x80, 1}
}

func (f *fakeModbus) requests() []modbusReq {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]modbusReq(nil), f.reqs...)
}

func clearFaults(f *fakeModbus) {
	f.exception, f.wrongTID, f.wrongUnit, f.silent, f.hangUp = 0, false, false, false, false
}

func (f *fakeModbus) with(fn func(f *fakeModbus)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

// putFloat32 stores a float32 high word first (order abcd).
func putFloat32(table map[int]uint16, addr int, v float32) {
	b := math.Float32bits(v)
	table[addr], table[addr+1] = uint16(b>>16), uint16(b)
}

func near(a, b float64) bool { return math.Abs(a-b) <= 1e-4*math.Max(1, math.Abs(b)) }

// readRegisterFixture reads "<hex address> <float>" lines into input registers.
func readRegisterFixture(t *testing.T, file string, table map[int]uint16) map[int]float64 {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	values := map[int]float64{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		a, v, _ := strings.Cut(line, " ")
		addr, err1 := strconv.ParseInt(a, 0, 32)
		f, err2 := strconv.ParseFloat(strings.TrimSpace(v), 32)
		if err1 != nil || err2 != nil {
			t.Fatalf("fixture line %q", line)
		}
		putFloat32(table, int(addr), float32(f))
		values[int(addr)] = f
	}
	return values
}

func TestModbusSDM630Package(t *testing.T) {
	srv := startModbus(t)
	srv.unit = 7
	readRegisterFixture(t, "testdata/eastron-sdm630/input-registers.txt", srv.input)
	d := loadPackage(t, "eastron-sdm630.yaml")

	keys := map[string]bool{}
	for _, s := range d.Settings {
		keys[s.Key] = true
	}
	if !keys["address"] || !keys["unit"] {
		t.Fatalf("standard settings missing: %+v", d.Settings)
	}

	res := Poll(context.Background(), d, Values{"address": srv.addr(), "unit": "7"})
	if !res.Up {
		t.Fatalf("down: %+v", res.Requests)
	}
	for _, r := range res.Requests {
		if r.Error != "" || r.Warning != "" {
			t.Errorf("request %s: %q %q", r.ID, r.Error, r.Warning)
		}
	}
	// adjacent registers are merged: 7 blocks instead of 19 reads, all input registers of unit 7
	reqs := srv.requests()
	if len(reqs) != 7 {
		t.Errorf("%d requests, want 7: %+v", len(reqs), reqs)
	}
	for _, r := range reqs {
		if r.fc != 4 || r.unit != 7 {
			t.Errorf("request %+v: only function 4 to unit 7 expected", r)
		}
	}
	if reqs[0].start != 0 || reqs[0].qty != 18 {
		t.Errorf("first block %+v, want registers 0–17", reqs[0])
	}
	checks := []struct {
		name   string
		labels []string
		want   float64
	}{
		{"sdm630_voltage_volts", []string{"phase", "L1"}, 231.4},
		{"sdm630_voltage_volts", []string{"phase", "L3"}, 232.1},
		{"sdm630_current_amperes", []string{"phase", "L3"}, 6.75},
		{"sdm630_power_watts", []string{"phase", "L2"}, 760},
		{"sdm630_power_factor", []string{"phase", "L1"}, 0.95},
		{"sdm630_power_total_watts", nil, 3160},
		{"sdm630_apparent_power_total_voltamperes", nil, 3375},
		{"sdm630_power_factor_total", nil, 0.9375},
		{"sdm630_frequency_hertz", nil, 50},
		{"sdm630_import_energy_wh", nil, 12345500},
		{"sdm630_export_energy_wh", nil, 678250},
		{"sdm630_total_energy_wh", nil, 13023750},
	}
	for _, c := range checks {
		if s, ok := sampleBy(res, c.name, c.labels...); !ok || !near(s.Value, c.want) {
			t.Errorf("%s %v = %v (found %v), want %v", c.name, c.labels, s.Value, ok, c.want)
		}
	}
	if n := len(res.Samples); n != 19 {
		t.Errorf("%d samples, want 19", n)
	}
	// the test output shows raw registers and decoded values
	if det := res.Requests[0].Details; len(det) != 19 || !strings.Contains(det[0], "voltage_l1 (input 0) [0x4367 0x6666] = 231.399") {
		t.Errorf("details %q", det)
	}

	// another unit behind the gateway does not answer: gateway exception
	srv.with(func(f *fakeModbus) { f.exception = 11 })
	res = Poll(context.Background(), d, Values{"address": srv.addr(), "unit": "7"})
	if res.Up || !strings.Contains(res.Requests[0].Error, "check the unit ID") {
		t.Errorf("gateway exception: %+v", res.Requests)
	}
}

func TestModbusDecode(t *testing.T) {
	bit := func(n int) *int { return &n }
	for _, tc := range []struct {
		r    ModbusRead
		raw  []byte
		want string
	}{
		{ModbusRead{Function: "holding", Type: "uint16", Order: "abcd"}, []byte{0xFF, 0xFE}, "65534"},
		{ModbusRead{Function: "holding", Type: "int16", Order: "abcd"}, []byte{0xFF, 0xFE}, "-2"},
		{ModbusRead{Function: "holding", Type: "int16", Order: "badc"}, []byte{0xFE, 0xFF}, "-2"},
		{ModbusRead{Function: "holding", Type: "uint16", Order: "abcd", Scale: 0.1}, []byte{0x03, 0xE8}, "100"},
		{ModbusRead{Function: "holding", Type: "int16", Order: "abcd", Scale: 0.1, Offset: -40}, []byte{0x01, 0x90}, "0"},
		// 0x12345678 in every byte order
		{ModbusRead{Function: "input", Type: "uint32", Order: "abcd"}, []byte{0x12, 0x34, 0x56, 0x78}, "305419896"},
		{ModbusRead{Function: "input", Type: "uint32", Order: "cdab"}, []byte{0x56, 0x78, 0x12, 0x34}, "305419896"},
		{ModbusRead{Function: "input", Type: "uint32", Order: "badc"}, []byte{0x34, 0x12, 0x78, 0x56}, "305419896"},
		{ModbusRead{Function: "input", Type: "uint32", Order: "dcba"}, []byte{0x78, 0x56, 0x34, 0x12}, "305419896"},
		{ModbusRead{Function: "input", Type: "int32", Order: "abcd"}, []byte{0xFF, 0xFF, 0xFF, 0xF6}, "-10"},
		{ModbusRead{Function: "input", Type: "int32", Order: "cdab"}, []byte{0xFF, 0xF6, 0xFF, 0xFF}, "-10"},
		// 1.5 = 0x3FC00000
		{ModbusRead{Function: "input", Type: "float32", Order: "abcd"}, []byte{0x3F, 0xC0, 0x00, 0x00}, "1.5"},
		{ModbusRead{Function: "input", Type: "float32", Order: "cdab"}, []byte{0x00, 0x00, 0x3F, 0xC0}, "1.5"},
		{ModbusRead{Function: "input", Type: "float32", Order: "badc"}, []byte{0xC0, 0x3F, 0x00, 0x00}, "1.5"},
		{ModbusRead{Function: "input", Type: "float32", Order: "dcba"}, []byte{0x00, 0x00, 0xC0, 0x3F}, "1.5"},
		// 64 bit: 0x0102030405060708, words reversed for cdab
		{ModbusRead{Function: "holding", Type: "uint64", Order: "abcd"}, []byte{1, 2, 3, 4, 5, 6, 7, 8}, "72623859790382856"},
		{ModbusRead{Function: "holding", Type: "uint64", Order: "cdab"}, []byte{7, 8, 5, 6, 3, 4, 1, 2}, "72623859790382856"},
		{ModbusRead{Function: "holding", Type: "int64", Order: "abcd"}, []byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, "-1"},
		{ModbusRead{Function: "holding", Type: "float64", Order: "abcd"}, []byte{0x40, 0x09, 0x21, 0xFB, 0x54, 0x44, 0x2D, 0x18}, "3.141592653589793"},
		{ModbusRead{Function: "holding", Type: "float64", Order: "dcba"}, []byte{0x18, 0x2D, 0x44, 0x54, 0xFB, 0x21, 0x09, 0x40}, "3.141592653589793"},
		{ModbusRead{Function: "holding", Type: "string", Order: "abcd", Count: 3}, []byte("UPS1\x00\x00"), "UPS1"},
		{ModbusRead{Function: "holding", Type: "string", Order: "badc", Count: 2}, []byte("PU1S"), "UPS1"},
		{ModbusRead{Function: "holding", Type: "bits", Order: "abcd", Bit: bit(0)}, []byte{0x00, 0x05}, "1"},
		{ModbusRead{Function: "holding", Type: "bits", Order: "abcd", Bit: bit(1)}, []byte{0x00, 0x05}, "0"},
		{ModbusRead{Function: "holding", Type: "bits", Order: "abcd", Bit: bit(15)}, []byte{0x80, 0x00}, "1"},
		{ModbusRead{Function: "input", Type: "bool", Order: "abcd"}, []byte{0x00, 0x02}, "1"},
		{ModbusRead{Function: "coil", Type: "bool"}, []byte{1}, "1"},
		{ModbusRead{Function: "discrete", Type: "bool"}, []byte{0}, "0"},
	} {
		got, err := modbusDecode(tc.r, tc.raw)
		if err != nil || got != tc.want {
			t.Errorf("%s %s % X: %q %v, want %q", tc.r.Type, tc.r.Order, tc.raw, got, err, tc.want)
		}
	}
	// NaN (e.g. an unconnected sensor or the wrong order) is an error, not a sample
	if _, err := modbusDecode(ModbusRead{Function: "input", Type: "float32", Order: "abcd"}, []byte{0x7F, 0xC0, 0, 0}); err == nil {
		t.Error("NaN accepted")
	}
}

func TestModbusBlocks(t *testing.T) {
	m := &Modbus{Reads: []ModbusRead{
		{Name: "a", Function: "holding", Address: 10, Type: "uint16"},
		{Name: "b", Function: "holding", Address: 11, Type: "float32"},
		{Name: "c", Function: "holding", Address: 15, Type: "uint16"},
		{Name: "d", Function: "input", Address: 11, Type: "uint16"},
		{Name: "e", Function: "holding", Address: 12, Type: "bits", Bit: new(int)}, // inside b
		{Name: "f", Function: "coil", Address: 0},
		{Name: "g", Function: "coil", Address: 7},
		{Name: "h", Function: "holding", Address: 200, Type: "uint16"},
		{Name: "i", Function: "holding", Address: 300, Type: "string", Count: 10},
	}}
	m.modbusDefaults()
	type blk struct {
		fc         byte
		start, qty int
	}
	got := func() []blk {
		var out []blk
		for _, b := range modbusBlocks(m) {
			out = append(out, blk{b.fc, b.start, b.qty})
		}
		return out
	}
	want := []blk{{1, 0, 1}, {1, 7, 1}, {3, 10, 3}, {3, 15, 1}, {3, 200, 1}, {3, 300, 10}, {4, 11, 1}}
	if g := got(); !equalBlocks(g, want) {
		t.Errorf("gap 0: %v, want %v", g, want)
	}
	m.Gap = 6
	want = []blk{{1, 0, 8}, {3, 10, 6}, {3, 200, 1}, {3, 300, 10}, {4, 11, 1}}
	if g := got(); !equalBlocks(g, want) {
		t.Errorf("gap 6: %v, want %v", g, want)
	}
	// a block never exceeds 125 registers
	m.Gap = 124
	for _, b := range modbusBlocks(m) {
		if b.fc >= 3 && b.qty > modbusMaxRegs {
			t.Errorf("block %+v longer than %d registers", b, modbusMaxRegs)
		}
	}
	// base 1: register 1 is protocol address 0
	m1 := &Modbus{Base: 1, Reads: []ModbusRead{{Name: "x", Function: "holding", Address: 1}}}
	m1.modbusDefaults()
	if b := modbusBlocks(m1); len(b) != 1 || b[0].start != 0 {
		t.Errorf("base 1: %+v", b)
	}
}

func equalBlocks[T comparable](a, b []T) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// The client is read-only by construction: only function codes 1 to 4 can be built or sent.
func TestModbusReadOnly(t *testing.T) {
	for name, fc := range modbusFunctions {
		if fc < 1 || fc > 4 {
			t.Errorf("function %s has code %d – only 1 to 4 (reads) are allowed", name, fc)
		}
	}
	for fc := 0; fc <= 255; fc++ {
		_, err := modbusRequestPDU(byte(fc), 0, 1)
		if fc >= 1 && fc <= 4 {
			if err != nil {
				t.Errorf("read function %d refused: %v", fc, err)
			}
			continue
		}
		if err == nil {
			t.Errorf("function code %d accepted – the client must never send anything but reads", fc)
		}
	}
	// writing function codes are not even put on the wire
	srv := startModbus(t)
	conn, err := net.Dial("tcp", srv.addr())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	for _, fc := range []byte{5, 6, 15, 16, 22, 23} {
		if _, err := modbusRead(conn, 1, fc, 0, 1); err == nil || !strings.Contains(err.Error(), "only reads") {
			t.Errorf("function %d: %v", fc, err)
		}
	}
	// a full poll over every function and type sends nothing else
	srv.holding[0], srv.holding[1], srv.input[5] = 1, 2, 3
	srv.coils[3], srv.discrete[4] = true, true
	m := &Modbus{Target: srv.addr(), Unit: "1", Reads: []ModbusRead{
		{Name: "a", Function: "holding", Address: 0, Type: "uint32"},
		{Name: "b", Function: "input", Address: 5},
		{Name: "c", Function: "coil", Address: 3},
		{Name: "d", Function: "discrete", Address: 4},
	}}
	res, err := modbusPoll(context.Background(), m, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.values["a"] != "65538" || res.values["b"] != "3" || res.values["c"] != "1" || res.values["d"] != "1" {
		t.Errorf("values %v", res.values)
	}
	for _, r := range srv.requests() {
		if r.fc < 1 || r.fc > 4 {
			t.Errorf("function code %d on the wire", r.fc)
		}
	}
	if n := len(srv.requests()); n != 4 {
		t.Errorf("%d requests, want 4", n)
	}
}

func TestModbusErrors(t *testing.T) {
	srv := startModbus(t)
	srv.holding[0] = 42
	poll := func(m *Modbus, timeout time.Duration) (*modbusResult, error) {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		return modbusPoll(ctx, m, Values{"address": srv.addr(), "unit": "1"}, nil, nil)
	}
	one := func() *Modbus { return &Modbus{Reads: []ModbusRead{{Name: "x", Function: "holding", Address: 0}}} }

	if res, err := poll(one(), time.Second); err != nil || res.values["x"] != "42" {
		t.Fatalf("plain read: %v %v", res, err)
	}
	// an address the device does not have: exception 2 for that block, the others still work
	m := &Modbus{Reads: []ModbusRead{{Name: "x", Function: "holding", Address: 0}, {Name: "y", Function: "holding", Address: 50}}}
	res, err := poll(m, time.Second)
	if err != nil || res.values["x"] != "42" || len(res.errors) != 1 || !strings.Contains(res.errors[0], "holding 50–50: exception 2: illegal data address") {
		t.Errorf("exception: %+v %v", res, err)
	}
	for _, tc := range []struct {
		set  func(f *fakeModbus)
		want string
	}{
		{func(f *fakeModbus) { f.wrongTID = true }, "answer to another request"},
		{func(f *fakeModbus) { f.wrongUnit = true }, "answer from unit 2"},
		{func(f *fakeModbus) { f.hangUp = true }, "closed the connection"},
		{func(f *fakeModbus) { f.silent = true }, "no answer in time"},
	} {
		srv.with(clearFaults)
		srv.with(tc.set)
		start := time.Now()
		_, err := poll(one(), 300*time.Millisecond)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("want %q, got %v", tc.want, err)
		}
		if time.Since(start) > 2*time.Second {
			t.Errorf("%q: the poll's deadline was not respected", tc.want)
		}
	}
	srv.with(clearFaults)

	// invalid targets and unit IDs are refused before connecting
	for _, v := range []Values{{"address": "", "unit": "1"}, {"address": "host:0", "unit": "1"}, {"address": "user@host", "unit": "1"}} {
		if _, err := modbusPoll(context.Background(), one(), v, nil, nil); err == nil || !strings.Contains(err.Error(), "invalid Modbus device") {
			t.Errorf("target %v: %v", v, err)
		}
	}
	for _, u := range []string{"", "256", "-1", "x"} {
		if _, err := modbusPoll(context.Background(), one(), Values{"address": srv.addr(), "unit": u}, nil, nil); err == nil || !strings.Contains(err.Error(), "invalid unit ID") {
			t.Errorf("unit %q: %v", u, err)
		}
	}

	// answers that do not fit the request are rejected
	for _, tc := range []struct {
		answer []byte
		want   string
	}{
		{[]byte{0, 9, 0, 1, 0, 5, 1, 3, 2, 0, 1}, "protocol identifier"},
		{[]byte{0, 9, 0, 0, 0, 1, 1}, "invalid Modbus answer"},
		{[]byte{0, 9, 0, 0, 0, 6, 1, 3, 2, 0, 1}, "closed the connection"},
		{[]byte{0, 9, 0, 0, 0, 5, 1, 4, 2, 0, 1}, "function code 4"},
		{[]byte{0, 9, 0, 0, 0, 7, 1, 3, 4, 0, 1, 0, 2}, "data bytes"},
	} {
		modbusTID.Store(8) // the next request has transaction 9
		rw := &scripted{answer: tc.answer}
		if _, err := modbusRead(rw, 1, 3, 0, 1); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("answer % X: %v, want %q", tc.answer, err, tc.want)
		}
	}
}

// scripted is a connection that returns a fixed answer.
type scripted struct {
	answer []byte
	pos    int
}

func (s *scripted) Write(p []byte) (int, error) { return len(p), nil }

func (s *scripted) Read(p []byte) (int, error) {
	if s.pos >= len(s.answer) {
		return 0, io.ErrUnexpectedEOF
	}
	n := copy(p, s.answer[s.pos:])
	s.pos += n
	return n, nil
}

// The core polls Modbus devices through the network guard like HTTP, SNMP and NUT.
func TestModbusGuard(t *testing.T) {
	srv := startModbus(t)
	readRegisterFixture(t, "testdata/eastron-sdm630/input-registers.txt", srv.input)
	stack, _ := netguard.ParseSubnets(netguard.DefaultStackSubnet)
	g := netguard.New(stack...)
	d := loadPackage(t, "eastron-sdm630.yaml")
	res := PollWith(context.Background(), d, Values{"address": srv.addr(), "unit": "1"}, g.DialContext)
	if res.Up || !strings.Contains(res.Requests[0].Error, "not allowed") {
		t.Fatalf("expected blocked: %+v", res.Requests)
	}
	if len(srv.requests()) != 0 {
		t.Error("the guard must block before anything is sent")
	}
}

func TestModbusValidation(t *testing.T) {
	base := `ironwatch: 1
id: modbus-test
version: 1.0.0
name: Modbus test
device:
  class: network
  collect:
    requests:
      - id: dev
`
	ok := "        metrics: [{name: x_value, value: v}]"
	for _, tc := range []struct{ req, want string }{
		{"        modbus: {reads: [{name: v, function: holding, address: 0}]}\n" + ok, ""},
		{"        format: modbus\n        modbus: {reads: [{name: v, function: input, address: 0x10, type: float32, order: cdab, scale: 0.1}]}\n" + ok, ""},
		{"        modbus: {target: \"{{address}}:5020\", unit: 3, base: 1, gap: 4, pause: 200ms, reads: [{name: v, function: holding, address: 40001}]}\n" + ok, ""},
		{"        modbus: {unit: \"{{unit}}\", reads: [{name: v, function: coil, address: 65535}]}\n" + ok, ""},
		{"        modbus: {reads: [{name: v, function: holding, address: 0}, {name: s, function: holding, address: 1, type: string, count: 8}]}\n        metrics: [{name: x_value, value: v, labels: {serial: s, phase: \"'L1'\"}}]", ""},
		{"        modbus: {reads: [{name: v, function: holding, address: 0, type: bits, bit: 3}]}\n" + ok, ""},
		// errors
		{"        modbus: {reads: [{name: v, function: write, address: 0}]}\n" + ok, "function: coil, discrete, holding or input"},
		{"        modbus: {reads: [{name: v, function: coil, address: 0, type: uint16}]}\n" + ok, "coils and discrete inputs are bool"},
		{"        modbus: {reads: [{name: v, function: holding, address: 0, type: int8}]}\n" + ok, "type:"},
		{"        modbus: {reads: [{name: v, function: holding, address: 0, order: xyzw}]}\n" + ok, "order:"},
		{"        modbus: {reads: [{name: v, function: holding, address: 65535, type: uint32}]}\n" + ok, "address: 0 to 65534"},
		{"        modbus: {reads: [{name: v, function: holding, address: -1}]}\n" + ok, "address"},
		{"        modbus: {base: 1, reads: [{name: v, function: holding, address: 0}]}\n" + ok, "address: 1 to"},
		{"        modbus: {base: 2, reads: [{name: v, function: holding, address: 2}]}\n" + ok, "base: 0 or 1"},
		{"        modbus: {unit: 300, reads: [{name: v, function: holding, address: 0}]}\n" + ok, "unit: 0 to 255"},
		{"        modbus: {gap: 200, reads: [{name: v, function: holding, address: 0}]}\n" + ok, "gap:"},
		{"        modbus: {pause: 10s, reads: [{name: v, function: holding, address: 0}]}\n" + ok, "pause:"},
		{"        modbus: {reads: [{name: v, function: holding, address: 0, type: string}]}\n" + ok, "count: 1 to 64"},
		{"        modbus: {reads: [{name: v, function: holding, address: 0, count: 2}]}\n" + ok, "count: only with type string"},
		{"        modbus: {reads: [{name: v, function: holding, address: 0, type: bits}]}\n" + ok, "bit: 0 to 15"},
		{"        modbus: {reads: [{name: v, function: holding, address: 0, bit: 2}]}\n" + ok, "bit: only with type bits"},
		{"        modbus: {reads: [{name: v, function: coil, address: 0, scale: 2}]}\n" + ok, "scale and offset only"},
		{"        modbus: {reads: [{name: v, function: holding, address: 0}, {name: v, function: holding, address: 1}]}\n" + ok, "name: unique"},
		{"        modbus: {reads: []}\n" + ok, "reads: 1 to 200"},
		{"        modbus: {reads: [{name: v, function: holding, address: 0}]}\n        metrics: [{name: x_value, value: w}]", `"w" is not a read`},
		{"        modbus: {reads: [{name: v, function: holding, address: 0}]}\n        metrics: [{name: x_value, value: v, labels: {phase: L1}}]", "neither a read"},
		{"        modbus: {reads: [{name: v, function: holding, address: 0}]}\n        metrics: [{name: x_value, value: v, oid: 1.3.6}]", "not used with Modbus"},
		{"        modbus: {reads: [{name: v, function: holding, address: 0}]}\n        url: http://x\n" + ok, "not used with Modbus"},
		{"        modbus: {reads: [{name: v, function: holding, address: 0}]}\n        metrics: []", "at least one metric"},
		{"        format: json\n        url: http://x\n        modbus: {reads: [{name: v, function: holding, address: 0}]}\n        metrics: [{name: x_value, value: a}]", "only with format modbus"},
	} {
		m, err := Parse([]byte(base + tc.req + "\n"))
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: %v", tc.req, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: got %v, want %q", tc.req, err, tc.want)
		case tc.want == "" && !NetworkOf(m).Modbus:
			t.Errorf("%s: network does not show Modbus", tc.req)
		}
	}
	m, err := Parse([]byte(base + "        modbus: {reads: [{name: v, function: holding, address: 0}]}\n" + ok + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !m.Device.DestinationSettings()["address"] {
		t.Error("the Modbus device is a destination setting")
	}
	if n := NetworkOf(m); !n.InstanceAddress || n.SNMP || n.NUT {
		t.Errorf("network %+v", n)
	}
	keys := map[string]string{}
	for _, s := range m.Device.Settings {
		keys[s.Key] = s.Default
	}
	if _, ok := keys["address"]; !ok || keys["unit"] != "1" {
		t.Errorf("standard settings %+v", m.Device.Settings)
	}
}
