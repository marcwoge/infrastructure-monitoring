// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Modbus is the Modbus TCP device a request reads (format "modbus"). The client is read-only
// by construction: it only builds the function codes 1 to 4 (read coils, discrete inputs,
// holding registers and input registers) – Modbus has no authentication, so Ironwatch never
// sends anything that could change a device. Target and Unit are templates; unset fields refer
// to the standard settings "address" and "unit".
type Modbus struct {
	Target string     `json:"target,omitempty"` // host or host:port (default port 502)
	Unit   ModbusUnit `json:"unit,omitempty"`   // unit identifier 0–255 (slave id behind a gateway)
	// Base is the number of the first register in the vendor's register map: 0 (protocol
	// addresses, default) or 1 (addresses counted from 1, as in many manuals).
	Base int `json:"base,omitempty"`
	// Gap merges reads that are at most this many registers (or coils) apart into one request.
	// Default 0: only adjacent reads are merged, so no unmapped address is ever requested.
	Gap int `json:"gap,omitempty"`
	// Pause between two requests for slow devices and gateways (at most 5s).
	Pause Duration     `json:"pause,omitempty"`
	Reads []ModbusRead `json:"reads"`
}

// ModbusRead is one value: its registers (or coil) and how to decode them. Metrics refer to it
// by name ("value: battery_charge"); string reads can also be labels.
type ModbusRead struct {
	Name     string `json:"name"`
	Function string `json:"function"`       // coil, discrete, holding, input
	Address  int    `json:"address"`        // as in the register map (see Modbus.Base)
	Type     string `json:"type,omitempty"` // see modbusTypes; default bool for coils/discrete, uint16 for registers
	// Order of the bytes on the wire for the big-endian value ABCD: abcd (default), cdab (words
	// swapped), badc (bytes in each word swapped) or dcba.
	Order  string  `json:"order,omitempty"`
	Count  int     `json:"count,omitempty"`  // string: number of registers
	Bit    *int    `json:"bit,omitempty"`    // bits: bit 0–15 of the register
	Scale  float64 `json:"scale,omitempty"`  // multiply the raw value (before offset)
	Offset float64 `json:"offset,omitempty"` // add after scaling
}

// ModbusUnit accepts the unit identifier as a number or as a template ("{{unit}}").
type ModbusUnit string

func (u *ModbusUnit) UnmarshalJSON(b []byte) error {
	var n json.Number
	if err := json.Unmarshal(b, &n); err == nil {
		*u = ModbusUnit(n.String())
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("unit: number or template")
	}
	*u = ModbusUnit(s)
	return nil
}

// modbusFunctions are the only function codes the client knows – all of them read.
var modbusFunctions = map[string]byte{"coil": 1, "discrete": 2, "holding": 3, "input": 4}

// modbusTypes maps a data type to its size in registers (0: given by count).
var modbusTypes = map[string]int{
	"bool": 1, "bits": 1, "int16": 1, "uint16": 1, "int32": 2, "uint32": 2, "float32": 2,
	"int64": 4, "uint64": 4, "float64": 4, "string": 0,
}

const (
	modbusDefaultPort = "502"
	modbusMaxReads    = 200
	modbusMaxRegs     = 125  // registers per request (FC 3/4)
	modbusMaxBits     = 2000 // coils / discrete inputs per request (FC 1/2)
	modbusMaxString   = 64   // registers of one string
	modbusMaxPause    = 5 * time.Second
)

func (m *Modbus) modbusDefaults() {
	if strings.TrimSpace(m.Target) == "" {
		m.Target = "{{address}}"
	}
	if strings.TrimSpace(string(m.Unit)) == "" {
		m.Unit = "{{unit}}"
	}
	for i := range m.Reads {
		r := &m.Reads[i]
		if r.Type == "" {
			if r.Function == "coil" || r.Function == "discrete" {
				r.Type = "bool"
			} else {
				r.Type = "uint16"
			}
		}
		if r.Order == "" {
			r.Order = "abcd"
		}
	}
}

// modbusSettings are the standard settings of Modbus packages, added when a request uses them
// and the package does not define them itself.
func modbusSettings() []Setting {
	return []Setting{
		{Key: "address", Type: "text", Required: true,
			Label: Text{"en": "Modbus device", "de": "Modbus-Gerät"},
			Help:  Text{"en": "Host name or IP address of the device or Modbus TCP gateway, optionally with port (default 502).", "de": "Hostname oder IP-Adresse des Geräts oder Modbus-TCP-Gateways, optional mit Port (Standard 502)."}},
		{Key: "unit", Type: "number", Required: true, Default: "1",
			Label: Text{"en": "Unit ID", "de": "Unit-ID"},
			Help:  Text{"en": "Modbus unit identifier (slave address) 0–255; behind a gateway the address of the device on the serial bus.", "de": "Modbus-Unit-ID (Slave-Adresse) 0–255; hinter einem Gateway die Adresse des Geräts am seriellen Bus."}},
	}
}

func addModbusSettings(d *Device) {
	used := map[string]bool{}
	for _, r := range d.Collect.Requests {
		if r.Modbus == nil {
			continue
		}
		for _, t := range []string{r.Modbus.Target, string(r.Modbus.Unit)} {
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
	for _, s := range modbusSettings() {
		if used[s.Key] && !have[s.Key] {
			add = append(add, s)
		}
	}
	if len(add) > 0 {
		d.Settings = append(add, d.Settings...)
	}
}

// size is the number of registers (or coils) a read covers.
func (r ModbusRead) size() int {
	if r.Type == "string" {
		return r.Count
	}
	return modbusTypes[r.Type]
}

// validateModbus checks the modbus block of a request (defaults already applied).
func validateModbus(m *Modbus, fail func(string, ...any), p string) map[string]bool {
	names := map[string]bool{}
	if m.Base != 0 && m.Base != 1 {
		fail("%s.base: 0 or 1", p)
	}
	if m.Gap < 0 || m.Gap > modbusMaxRegs-1 {
		fail("%s.gap: 0 to %d", p, modbusMaxRegs-1)
	}
	if m.Pause < 0 || time.Duration(m.Pause) > modbusMaxPause {
		fail("%s.pause: 0 to 5s", p)
	}
	if u := strings.TrimSpace(string(m.Unit)); !placeholder.MatchString(u) {
		if n, err := strconv.Atoi(u); err != nil || n < 0 || n > 255 {
			fail("%s.unit: 0 to 255 or a setting such as {{unit}}", p)
		}
	}
	if len(m.Reads) == 0 || len(m.Reads) > modbusMaxReads {
		fail("%s.reads: 1 to %d reads", p, modbusMaxReads)
	}
	for i, r := range m.Reads {
		rp := fmt.Sprintf("%s.reads[%d]", p, i)
		if !keyPattern.MatchString(r.Name) || names[r.Name] {
			fail("%s.name: unique identifier", rp)
		}
		names[r.Name] = true
		fc, ok := modbusFunctions[r.Function]
		if !ok {
			fail("%s.function: coil, discrete, holding or input", rp)
			continue
		}
		bitFunc := fc == 1 || fc == 2
		size, ok := modbusTypes[r.Type]
		switch {
		case !ok:
			fail("%s.type: bool, bits, int16, uint16, int32, uint32, int64, uint64, float32, float64 or string", rp)
			continue
		case bitFunc && r.Type != "bool":
			fail("%s.type: coils and discrete inputs are bool", rp)
			continue
		}
		switch r.Order {
		case "abcd", "cdab", "badc", "dcba":
		default:
			fail("%s.order: abcd, cdab, badc or dcba", rp)
		}
		if r.Type == "string" {
			if r.Count < 1 || r.Count > modbusMaxString {
				fail("%s.count: 1 to %d registers for a string", rp, modbusMaxString)
			}
			size = r.Count
		} else if r.Count != 0 {
			fail("%s.count: only with type string", rp)
		}
		if r.Type == "bits" {
			if r.Bit == nil || *r.Bit < 0 || *r.Bit > 15 {
				fail("%s.bit: 0 to 15 with type bits", rp)
			}
		} else if r.Bit != nil {
			fail("%s.bit: only with type bits", rp)
		}
		if (r.Scale != 0 || r.Offset != 0) && (r.Type == "string" || r.Type == "bool" || r.Type == "bits") {
			fail("%s: scale and offset only with numeric types", rp)
		}
		if size < 1 {
			size = 1
		}
		if a := r.Address - m.Base; a < 0 || a+size-1 > 0xFFFF {
			fail("%s.address: %d to %d", rp, m.Base, 0xFFFF+m.Base-size+1)
		}
	}
	return names
}

// validateModbusMetric checks one metric of a Modbus request: value names a read.
func validateModbusMetric(mt Metric, reads map[string]bool, fail func(string, ...any), mp string) {
	if mt.Value == "" && mt.Const == nil {
		fail("%s: value (the name of a read) or const required", mp)
	} else if mt.Const == nil && !reads[mt.Value] {
		fail("%s.value: %q is not a read of this request", mp, mt.Value)
	}
	if mt.Each != "" || mt.Regex != "" || mt.OID != "" || mt.Walk != "" {
		fail("%s: each, regex, oid and walk are not used with Modbus", mp)
	}
	for l, path := range mt.Labels {
		if !reads[path] && !modbusLiteral.MatchString(path) {
			fail("%s.labels.%s: %q is neither a read of this request nor fixed text in single quotes ('L1')", mp, l, path)
		}
	}
}

// ---------- polling ----------

func runModbus(ctx context.Context, d *Device, r *Request, v Values, dial DialFunc) ([]Sample, RequestResult) {
	rr := RequestResult{ID: r.ID}
	res, err := modbusPoll(ctx, r.Modbus, v, dial, func(host string) error { return checkCredentialTarget(d, r, v, host) })
	if err != nil {
		rr.Error = err.Error()
		return nil, rr
	}
	rr.Details = res.details
	samples, err := extractTree(r.Metrics, modbusNode{values: res.values})
	var problems []string
	problems = append(problems, res.errors...)
	if err != nil {
		problems = append(problems, err.Error())
	}
	if len(problems) > 0 {
		msg := strings.Join(problems, "; ")
		if len(samples) > 0 {
			rr.Warning = msg
		} else {
			rr.Error = msg
		}
	}
	return samples, rr
}

// modbusBlock is one read request: consecutive registers (or coils) of one function.
type modbusBlock struct {
	fc    byte
	start int // protocol address
	qty   int
	reads []int // indexes into Modbus.Reads
}

// modbusBlocks groups the reads into as few requests as the limits allow.
func modbusBlocks(m *Modbus) []modbusBlock {
	idx := make([]int, len(m.Reads))
	for i := range idx {
		idx[i] = i
	}
	addr := func(i int) int { return m.Reads[i].Address - m.Base }
	fc := func(i int) byte { return modbusFunctions[m.Reads[i].Function] }
	sort.SliceStable(idx, func(a, b int) bool {
		if fc(idx[a]) != fc(idx[b]) {
			return fc(idx[a]) < fc(idx[b])
		}
		return addr(idx[a]) < addr(idx[b])
	})
	var out []modbusBlock
	for _, i := range idx {
		f, start, size := fc(i), addr(i), m.Reads[i].size()
		limit := modbusMaxRegs
		if f == 1 || f == 2 {
			limit = modbusMaxBits
		}
		if n := len(out); n > 0 {
			b := &out[n-1]
			end := b.start + b.qty // first address after the block
			if b.fc == f && start <= end+m.Gap && max(end, start+size)-b.start <= limit {
				b.qty = max(end, start+size) - b.start
				b.reads = append(b.reads, i)
				continue
			}
		}
		out = append(out, modbusBlock{fc: f, start: start, qty: size, reads: []int{i}})
	}
	return out
}

type modbusResult struct {
	values  map[string]string
	details []string // per read: address, raw registers and decoded value (shown by Test)
	errors  []string // blocks the device refused (exception responses)
}

// modbusTID numbers the requests; a fresh connection per poll makes stray answers unlikely,
// but each answer is still checked against its request.
var modbusTID atomic.Uint32

func modbusPoll(ctx context.Context, m *Modbus, v Values, dial DialFunc, allow func(host string) error) (*modbusResult, error) {
	if m == nil {
		return nil, fmt.Errorf("modbus: no reads")
	}
	cfg := *m
	cfg.Reads = append([]ModbusRead(nil), m.Reads...)
	cfg.modbusDefaults()
	target := strings.TrimSpace(Expand(cfg.Target, v))
	host, port := target, modbusDefaultPort
	if h, p, err := net.SplitHostPort(target); err == nil {
		host, port = h, p
	}
	host = strings.Trim(host, "[]")
	pn, err := strconv.Atoi(port)
	if host == "" || strings.ContainsAny(host, " /?#@") || err != nil || pn < 1 || pn > 65535 {
		return nil, fmt.Errorf("invalid Modbus device %q (host or host:port)", target)
	}
	unitText := strings.TrimSpace(Expand(string(cfg.Unit), v))
	unit, err := strconv.Atoi(unitText)
	if err != nil || unit < 0 || unit > 255 {
		return nil, fmt.Errorf("invalid unit ID %q (0 to 255)", unitText)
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
			return nil, fmt.Errorf("Modbus device %s: port closed (is Modbus TCP enabled on this device?)", addr)
		}
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	}

	res := &modbusResult{values: map[string]string{}}
	raw := make([][]byte, len(cfg.Reads))
	for bi, b := range modbusBlocks(&cfg) {
		if bi > 0 && cfg.Pause > 0 {
			t := time.NewTimer(time.Duration(cfg.Pause))
			select {
			case <-ctx.Done():
				t.Stop()
				return nil, fmt.Errorf("Modbus device %s: no answer in time", addr)
			case <-t.C:
			}
		}
		data, err := modbusRead(conn, byte(unit), b.fc, b.start, b.qty)
		var ex *modbusException
		if errors.As(err, &ex) {
			// the device refuses this block (e.g. an address it does not have); the other blocks may work
			first, last := b.start+cfg.Base, b.start+b.qty-1+cfg.Base
			res.errors = append(res.errors, fmt.Sprintf("%s %d–%d: %v", functionName(b.fc), first, last, ex))
			continue
		}
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return nil, fmt.Errorf("Modbus device %s: no answer in time", addr)
			}
			return nil, fmt.Errorf("Modbus device %s: %w", addr, err)
		}
		for _, i := range b.reads {
			raw[i] = modbusSlice(data, b, cfg.Reads[i], cfg.Base)
		}
	}
	for i, r := range cfg.Reads {
		if raw[i] == nil {
			continue
		}
		val, err := modbusDecode(r, raw[i])
		where := fmt.Sprintf("%s %d", r.Function, r.Address)
		if err != nil {
			res.errors = append(res.errors, r.Name+": "+err.Error())
			res.details = append(res.details, fmt.Sprintf("%s (%s) %s: %v", r.Name, where, modbusRaw(r, raw[i]), err))
			continue
		}
		res.values[r.Name] = val
		res.details = append(res.details, fmt.Sprintf("%s (%s) %s = %s", r.Name, where, modbusRaw(r, raw[i]), val))
	}
	return res, nil
}

func functionName(fc byte) string {
	for n, f := range modbusFunctions {
		if f == fc {
			return n
		}
	}
	return "function " + strconv.Itoa(int(fc))
}

// modbusSlice cuts the bytes of one read out of a block answer: registers as 2 bytes each in
// wire order, a coil or discrete input as one byte 0 or 1.
func modbusSlice(data []byte, b modbusBlock, r ModbusRead, base int) []byte {
	off := r.Address - base - b.start
	if b.fc == 1 || b.fc == 2 {
		return []byte{(data[off/8] >> (off % 8)) & 1}
	}
	return data[2*off : 2*(off+r.size())]
}

// modbusRaw shows raw registers as hex words (coils as 0/1) for the test output.
func modbusRaw(r ModbusRead, raw []byte) string {
	if r.Function == "coil" || r.Function == "discrete" {
		return "[" + strconv.Itoa(int(raw[0])) + "]"
	}
	words := make([]string, 0, len(raw)/2)
	for i := 0; i+1 < len(raw); i += 2 {
		words = append(words, fmt.Sprintf("0x%04X", binary.BigEndian.Uint16(raw[i:])))
	}
	return "[" + strings.Join(words, " ") + "]"
}

// modbusDecode turns the raw bytes of a read into the text a metric reads.
func modbusDecode(r ModbusRead, raw []byte) (string, error) {
	if r.Function == "coil" || r.Function == "discrete" {
		return strconv.Itoa(int(raw[0] & 1)), nil
	}
	b := append([]byte(nil), raw...)
	if r.Order == "cdab" || r.Order == "dcba" {
		// words swapped: the last register on the wire holds the most significant word
		for i, j := 0, len(b)/2-1; i < j; i, j = i+1, j-1 {
			b[2*i], b[2*i+1], b[2*j], b[2*j+1] = b[2*j], b[2*j+1], b[2*i], b[2*i+1]
		}
	}
	if r.Order == "badc" || r.Order == "dcba" {
		for i := 0; i+1 < len(b); i += 2 {
			b[i], b[i+1] = b[i+1], b[i]
		}
	}
	// integers without scaling keep every digit (a float64 would round large counters)
	exact := r.Scale == 0 && r.Offset == 0
	var f float64
	switch r.Type {
	case "string":
		return strings.TrimSpace(strings.Trim(string(b), "\x00 ")), nil
	case "bool":
		return map[bool]string{true: "1", false: "0"}[binary.BigEndian.Uint16(b) != 0], nil
	case "bits":
		return strconv.Itoa(int(binary.BigEndian.Uint16(b)>>uint(*r.Bit)) & 1), nil
	case "uint16":
		f = float64(binary.BigEndian.Uint16(b))
	case "int16":
		f = float64(int16(binary.BigEndian.Uint16(b)))
	case "uint32":
		f = float64(binary.BigEndian.Uint32(b))
	case "int32":
		f = float64(int32(binary.BigEndian.Uint32(b)))
	case "uint64":
		if exact {
			return strconv.FormatUint(binary.BigEndian.Uint64(b), 10), nil
		}
		f = float64(binary.BigEndian.Uint64(b))
	case "int64":
		if exact {
			return strconv.FormatInt(int64(binary.BigEndian.Uint64(b)), 10), nil
		}
		f = float64(int64(binary.BigEndian.Uint64(b)))
	case "float32":
		f = float64(math.Float32frombits(binary.BigEndian.Uint32(b)))
	case "float64":
		f = math.Float64frombits(binary.BigEndian.Uint64(b))
	default:
		return "", fmt.Errorf("unknown type %q", r.Type)
	}
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "", fmt.Errorf("not a finite number (wrong type or order?)")
	}
	if r.Scale != 0 {
		f *= r.Scale
	}
	f += r.Offset
	return strconv.FormatFloat(f, 'f', -1, 64), nil
}

// modbusException is an exception response of the device.
type modbusException struct{ code byte }

func (e *modbusException) Error() string {
	text := map[byte]string{
		1:  "illegal function – the device does not support this read",
		2:  "illegal data address – the device has no such register (check base 0/1 in the register map)",
		3:  "illegal data value – too many registers in one request",
		4:  "server device failure",
		5:  "acknowledge – the device needs more time",
		6:  "server device busy",
		10: "gateway path unavailable",
		11: "gateway target device failed to respond (check the unit ID)",
	}[e.code]
	if text == "" {
		text = "unknown exception"
	}
	return fmt.Sprintf("exception %d: %s", e.code, text)
}

// modbusRequestPDU builds a read request. It refuses every function code other than 1 to 4,
// so the client cannot write even if a caller asked for it.
func modbusRequestPDU(fc byte, start, qty int) ([]byte, error) {
	limit := modbusMaxRegs
	switch fc {
	case 1, 2:
		limit = modbusMaxBits
	case 3, 4:
	default:
		return nil, fmt.Errorf("function code %d refused: Ironwatch only reads (function codes 1 to 4)", fc)
	}
	if start < 0 || start > 0xFFFF || qty < 1 || qty > limit || start+qty-1 > 0xFFFF {
		return nil, fmt.Errorf("invalid read: address %d, quantity %d", start, qty)
	}
	return []byte{fc, byte(start >> 8), byte(start), byte(qty >> 8), byte(qty)}, nil
}

// modbusRead sends one read request and returns the data bytes of the answer.
func modbusRead(conn io.ReadWriter, unit, fc byte, start, qty int) ([]byte, error) {
	pdu, err := modbusRequestPDU(fc, start, qty)
	if err != nil {
		return nil, err
	}
	tid := uint16(modbusTID.Add(1))
	adu := make([]byte, 7, 7+len(pdu))
	binary.BigEndian.PutUint16(adu[0:], tid)
	binary.BigEndian.PutUint16(adu[2:], 0) // protocol identifier: Modbus
	binary.BigEndian.PutUint16(adu[4:], uint16(1+len(pdu)))
	adu[6] = unit
	adu = append(adu, pdu...)
	if _, err := conn.Write(adu); err != nil {
		return nil, err
	}

	var hdr [7]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, modbusEOF(err)
	}
	length := int(binary.BigEndian.Uint16(hdr[4:]))
	switch {
	case binary.BigEndian.Uint16(hdr[2:]) != 0:
		return nil, fmt.Errorf("not a Modbus TCP answer (protocol identifier %d)", binary.BigEndian.Uint16(hdr[2:]))
	case length < 3 || length > 254: // unit + PDU of at most 253 bytes
		return nil, fmt.Errorf("invalid Modbus answer (length %d)", length)
	}
	body := make([]byte, length-1)
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil, modbusEOF(err)
	}
	if got := binary.BigEndian.Uint16(hdr[0:]); got != tid {
		return nil, fmt.Errorf("answer to another request (transaction %d, expected %d)", got, tid)
	}
	if hdr[6] != unit {
		return nil, fmt.Errorf("answer from unit %d, expected %d", hdr[6], unit)
	}
	switch body[0] {
	case fc | 0x80:
		return nil, &modbusException{code: body[1]}
	case fc:
	default:
		return nil, fmt.Errorf("answer with function code %d to function %d", body[0], fc)
	}
	want := 2 * qty
	if fc == 1 || fc == 2 {
		want = (qty + 7) / 8
	}
	if int(body[1]) != want || len(body) != 2+want {
		return nil, fmt.Errorf("answer with %d data bytes, expected %d", len(body)-2, want)
	}
	return body[2:], nil
}

func modbusEOF(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return fmt.Errorf("the device closed the connection (wrong unit ID, or connection limit reached?)")
	}
	return err
}

// modbusLiteral is a fixed label value in single quotes, e.g. phase: "'L1'" – registers have no
// names, so labels such as the phase are written into the package.
var modbusLiteral = regexp.MustCompile(`^'[^']{0,64}'$`)

// modbusNode looks up decoded reads by name; a path in single quotes is fixed text.
type modbusNode struct {
	values map[string]string
	value  *string
}

func (n modbusNode) lookup(path string) (node, bool) {
	if n.value != nil {
		return n, path == "" || path == "."
	}
	if v, ok := n.values[path]; ok {
		return modbusNode{value: &v}, true
	}
	if modbusLiteral.MatchString(path) {
		v := path[1 : len(path)-1]
		return modbusNode{value: &v}, true
	}
	return nil, false
}

func (n modbusNode) each(string) []node { return nil }

func (n modbusNode) text() (string, bool) {
	if n.value == nil {
		return "", false
	}
	return *n.value, true
}
