// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
)

// BACnet is the BACnet/IP device a request reads (format "bacnet"). The client is read-only by
// construction: the only confirmed services it can encode are ReadProperty and
// ReadPropertyMultiple, the only unconfirmed one is Who-Is – BACnet/IP has no authentication, so
// Ironwatch never sends anything that could change a value, a setpoint or the device state.
// Target, Device, Network, MAC and Discover are templates; an unset target refers to the standard
// setting "address".
type BACnet struct {
	Target string `json:"target,omitempty"` // host or host:port (default port 47808 = 0xBAC0)
	// Device is the device instance number. It is only needed for reads of the device object and
	// to pick one device when discovering; empty: the device object is read with the wildcard
	// instance 4194303 ("the device that answers").
	Device NumText `json:"device,omitempty"`
	// Network and MAC address a device behind a BACnet router (e.g. MS/TP): the network number
	// and the device's address on that network (MS/TP 0–254, or hex such as c0a80a32bac0).
	Network NumText `json:"network,omitempty"`
	MAC     NumText `json:"mac,omitempty"`
	// Discover sends Who-Is to the target first and reads the device that answers with I-Am. On
	// a site collector the target may be the broadcast address of the local subnet.
	Discover Flag `json:"discover,omitempty"`
	// Batch is the number of properties per ReadPropertyMultiple request (default 16); 1 reads
	// every property with ReadProperty. Devices without ReadPropertyMultiple fall back on their own.
	Batch int          `json:"batch,omitempty"`
	Reads []BACnetRead `json:"reads"`
}

// BACnetRead is one property of one object. Metrics refer to it by name ("value: supply_temp");
// text properties such as object-name can also be labels.
type BACnetRead struct {
	Name string `json:"name"`
	// Object is "type:instance", e.g. analog-input:3 or ai:3, "device" for the device object, or a
	// template such as "{{supply_object}}". A template that expands to nothing skips the read.
	Object string `json:"object"`
	// Property is a property name (see bacnetProperties) or number; default present-value.
	Property NumText `json:"property,omitempty"`
	Index    *int    `json:"index,omitempty"` // array index of array properties
	// Bit picks one flag of a bit string, e.g. 0 in-alarm, 1 fault, 2 overridden, 3 out-of-service
	// of status-flags. Without bit a bit string is a number (bit 0 = 1, bit 1 = 2, …).
	Bit *int `json:"bit,omitempty"`
}

// NumText is a template that may also be written as a number (device: 1234 or "{{device_instance}}").
type NumText string

func (n *NumText) UnmarshalJSON(b []byte) error {
	var num json.Number
	if err := json.Unmarshal(b, &num); err == nil {
		*n = NumText(num.String())
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("number or text expected")
	}
	*n = NumText(s)
	return nil
}

// bacnetObjectTypes are the object types reads may name (short forms in bacnetObjectShort).
var bacnetObjectTypes = map[string]uint32{
	"analog-input": 0, "analog-output": 1, "analog-value": 2,
	"binary-input": 3, "binary-output": 4, "binary-value": 5,
	"device":            8,
	"multi-state-input": 13, "multi-state-output": 14, "multi-state-value": 19,
}

var bacnetObjectShort = map[string]string{
	"ai": "analog-input", "ao": "analog-output", "av": "analog-value",
	"bi": "binary-input", "bo": "binary-output", "bv": "binary-value",
	"msi": "multi-state-input", "mso": "multi-state-output", "msv": "multi-state-value", "dev": "device",
}

// bacnetProperties are the property names reads may use; other properties by number.
var bacnetProperties = map[string]uint32{
	"present-value": 85, "status-flags": 111, "event-state": 36, "out-of-service": 81, "units": 117,
	"reliability": 103, "object-name": 77, "description": 28, "high-limit": 45, "low-limit": 59,
	"number-of-states": 74, "system-status": 112, "vendor-name": 121, "vendor-identifier": 120,
	"model-name": 70, "firmware-revision": 44, "application-software-version": 12, "location": 58,
	"protocol-revision": 139,
}

const (
	bacnetDefaultPort  = "47808"
	bacnetWildcard     = 4194303 // device instance "any device" (only for the device object)
	bacnetMaxInstance  = 4194303
	bacnetMaxReads     = 200
	bacnetDefaultBatch = 16
	bacnetMaxBatch     = 50
	bacnetAttempts     = 3
	bacnetAttemptWait  = 2 * time.Second
	bacnetMaxPacket    = 1500

	bacnetServiceReadProperty         = 12
	bacnetServiceReadPropertyMultiple = 14
	bacnetServiceWhoIs                = 8
	bacnetServiceIAm                  = 0
)

// bacnetReadServices are the only confirmed services the client can encode – both read.
var bacnetReadServices = map[byte]string{bacnetServiceReadProperty: "ReadProperty", bacnetServiceReadPropertyMultiple: "ReadPropertyMultiple"}

func (b *BACnet) bacnetDefaults() {
	if strings.TrimSpace(b.Target) == "" {
		b.Target = "{{address}}"
	}
	for i := range b.Reads {
		if strings.TrimSpace(string(b.Reads[i].Property)) == "" {
			b.Reads[i].Property = "present-value"
		}
	}
}

// bacnetSettings are the standard settings of BACnet packages, added when a request uses them
// and the package does not define them itself.
func bacnetSettings() []Setting {
	return []Setting{
		{Key: "address", Type: "text", Required: true,
			Label: Text{"en": "BACnet device", "de": "BACnet-Gerät"},
			Help:  Text{"en": "Host name or IP address of the BACnet/IP device (or of the BACnet router in front of it), optionally with port (default 47808).", "de": "Hostname oder IP-Adresse des BACnet/IP-Geräts (oder des BACnet-Routers davor), optional mit Port (Standard 47808)."}},
		{Key: "device_instance", Type: "number",
			Label: Text{"en": "Device instance", "de": "Geräteinstanz"},
			Help:  Text{"en": "BACnet device instance number (0–4194302). Optional: only needed to read the device object of one particular device.", "de": "BACnet-Geräteinstanznummer (0–4194302). Optional: nur nötig, um das Device-Objekt eines bestimmten Geräts zu lesen."}},
	}
}

func addBACnetSettings(d *Device) {
	used := map[string]bool{}
	for _, r := range d.Collect.Requests {
		if r.BACnet == nil {
			continue
		}
		for _, t := range []string{r.BACnet.Target, string(r.BACnet.Device)} {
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
	for _, s := range bacnetSettings() {
		if used[s.Key] && !have[s.Key] {
			add = append(add, s)
		}
	}
	if len(add) > 0 {
		d.Settings = append(add, d.Settings...)
	}
}

// bacnetObject is a parsed object identifier.
type bacnetObject struct {
	typ, instance uint32
	device        bool // "device" without instance: the configured device instance
}

func (o bacnetObject) String() string {
	for n, t := range bacnetObjectTypes {
		if t == o.typ {
			return n + ":" + strconv.FormatUint(uint64(o.instance), 10)
		}
	}
	return strconv.FormatUint(uint64(o.typ), 10) + ":" + strconv.FormatUint(uint64(o.instance), 10)
}

// parseBACnetObject reads "analog-input:3", "ai:3", "device" or "device:1234".
func parseBACnetObject(s string) (bacnetObject, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	name, inst, hasInst := strings.Cut(s, ":")
	if long, ok := bacnetObjectShort[name]; ok {
		name = long
	}
	typ, ok := bacnetObjectTypes[name]
	if !ok {
		return bacnetObject{}, fmt.Errorf("unknown object type %q (analog-input, analog-output, analog-value, binary-input, binary-output, binary-value, multi-state-input, multi-state-output, multi-state-value or device)", name)
	}
	if !hasInst {
		if name == "device" {
			return bacnetObject{typ: typ, device: true}, nil
		}
		return bacnetObject{}, fmt.Errorf("object %q: type:instance such as analog-input:3", s)
	}
	n, err := strconv.ParseUint(strings.TrimSpace(inst), 10, 32)
	if err != nil || n > bacnetMaxInstance {
		return bacnetObject{}, fmt.Errorf("object %q: instance 0 to %d", s, bacnetMaxInstance)
	}
	return bacnetObject{typ: typ, instance: uint32(n)}, nil
}

// parseBACnetProperty reads a property name or number.
func parseBACnetProperty(s string) (uint32, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if id, ok := bacnetProperties[s]; ok {
		return id, nil
	}
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil || n > bacnetMaxInstance {
		return 0, fmt.Errorf("unknown property %q (a name such as present-value, status-flags, event-state, out-of-service, units, or a number)", s)
	}
	return uint32(n), nil
}

// parseBACnetMAC reads the address of a device behind a router: MS/TP 0–254 or hex bytes.
func parseBACnetMAC(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if n, err := strconv.Atoi(s); err == nil {
		if n < 0 || n > 254 {
			return nil, fmt.Errorf("MS/TP address 0 to 254")
		}
		return []byte{byte(n)}, nil
	}
	b, err := hex.DecodeString(strings.NewReplacer(":", "", "-", "", " ", "").Replace(strings.TrimPrefix(strings.ToLower(s), "0x")))
	if err != nil || len(b) < 1 || len(b) > 7 {
		return nil, fmt.Errorf("MS/TP address 0 to 254 or 1 to 7 hex bytes such as c0a80a32bac0")
	}
	return b, nil
}

func isTemplate(s string) bool { return placeholder.MatchString(s) }

// validateBACnet checks the bacnet block of a request (defaults already applied).
func validateBACnet(b *BACnet, fail func(string, ...any), p string) map[string]bool {
	names := map[string]bool{}
	if b.Batch < 0 || b.Batch > bacnetMaxBatch {
		fail("%s.batch: 0 (default %d) to %d properties per request", p, bacnetDefaultBatch, bacnetMaxBatch)
	}
	if f := strings.TrimSpace(string(b.Discover)); f != "" && f != "true" && f != "false" && !isTemplate(f) {
		fail("%s.discover: true, false or a setting such as {{discover}}", p)
	}
	if dev := strings.TrimSpace(string(b.Device)); dev != "" && !isTemplate(dev) {
		if n, err := strconv.Atoi(dev); err != nil || n < 0 || n >= bacnetWildcard {
			fail("%s.device: device instance 0 to %d or a setting such as {{device_instance}}", p, bacnetWildcard-1)
		}
	}
	if nw := strings.TrimSpace(string(b.Network)); nw != "" && !isTemplate(nw) {
		if n, err := strconv.Atoi(nw); err != nil || n < 1 || n > 65534 {
			fail("%s.network: network number 1 to 65534 or a setting", p)
		}
	}
	if mac := strings.TrimSpace(string(b.MAC)); mac != "" {
		if strings.TrimSpace(string(b.Network)) == "" {
			fail("%s.mac: only with network", p)
		} else if !isTemplate(mac) {
			if _, err := parseBACnetMAC(mac); err != nil {
				fail("%s.mac: %v", p, err)
			}
		}
	}
	if len(b.Reads) == 0 || len(b.Reads) > bacnetMaxReads {
		fail("%s.reads: 1 to %d reads", p, bacnetMaxReads)
	}
	for i, r := range b.Reads {
		rp := fmt.Sprintf("%s.reads[%d]", p, i)
		if !keyPattern.MatchString(r.Name) || names[r.Name] {
			fail("%s.name: unique identifier", rp)
		}
		names[r.Name] = true
		if strings.TrimSpace(r.Object) == "" {
			fail("%s.object: type:instance such as analog-input:3, or a setting", rp)
		} else if !isTemplate(r.Object) {
			if _, err := parseBACnetObject(r.Object); err != nil {
				fail("%s.object: %v", rp, err)
			}
		}
		if _, err := parseBACnetProperty(string(r.Property)); err != nil {
			fail("%s.property: %v", rp, err)
		}
		if r.Index != nil && *r.Index < 0 {
			fail("%s.index: 0 or more", rp)
		}
		if r.Bit != nil && (*r.Bit < 0 || *r.Bit > 31) {
			fail("%s.bit: 0 to 31", rp)
		}
	}
	return names
}

// validateBACnetMetric checks one metric of a BACnet request: value names a read.
func validateBACnetMetric(mt Metric, reads map[string]bool, fail func(string, ...any), mp string) {
	if mt.Value == "" && mt.Const == nil {
		fail("%s: value (the name of a read) or const required", mp)
	} else if mt.Const == nil && !reads[mt.Value] {
		fail("%s.value: %q is not a read of this request", mp, mt.Value)
	}
	if mt.Each != "" || mt.Regex != "" || mt.OID != "" || mt.Walk != "" {
		fail("%s: each, regex, oid and walk are not used with BACnet", mp)
	}
	for l, path := range mt.Labels {
		if !reads[path] && !modbusLiteral.MatchString(path) {
			fail("%s.labels.%s: %q is neither a read of this request nor fixed text in single quotes ('supply')", mp, l, path)
		}
	}
}

// ---------- polling ----------

func runBACnet(ctx context.Context, d *Device, r *Request, v Values, dial DialFunc) ([]Sample, RequestResult) {
	rr := RequestResult{ID: r.ID}
	res, err := bacnetPoll(ctx, r.BACnet, v, dial, func(host string) error { return checkCredentialTarget(d, r, v, host) })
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

type bacnetResult struct {
	values  map[string]string
	details []string
	errors  []string
}

// bacnetRef is one property to read.
type bacnetRef struct {
	read  int // index into BACnet.Reads
	obj   bacnetObject
	prop  uint32
	index *int
}

// bacnetValue is the answer for one property: the value or the error the device reported.
type bacnetValue struct {
	tag   bacnetTag // first application-tagged value
	count int       // number of values (lists and arrays)
	err   error
}

func bacnetPoll(ctx context.Context, b *BACnet, v Values, dial DialFunc, allow func(host string) error) (*bacnetResult, error) {
	if b == nil {
		return nil, fmt.Errorf("bacnet: no reads")
	}
	cfg := *b
	cfg.Reads = append([]BACnetRead(nil), b.Reads...)
	cfg.bacnetDefaults()
	target := strings.TrimSpace(Expand(cfg.Target, v))
	host, port := target, bacnetDefaultPort
	if h, p, err := net.SplitHostPort(target); err == nil {
		host, port = h, p
	}
	host = strings.Trim(host, "[]")
	pn, err := strconv.Atoi(port)
	if host == "" || strings.ContainsAny(host, " /?#@") || err != nil || pn < 1 || pn > 65535 {
		return nil, fmt.Errorf("invalid BACnet device %q (host or host:port)", target)
	}
	device := -1
	if s := strings.TrimSpace(Expand(string(cfg.Device), v)); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 || n >= bacnetWildcard {
			return nil, fmt.Errorf("invalid device instance %q (0 to %d)", s, bacnetWildcard-1)
		}
		device = n
	}
	var dnet int
	var dadr []byte
	if s := strings.TrimSpace(Expand(string(cfg.Network), v)); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 65534 {
			return nil, fmt.Errorf("invalid BACnet network number %q (1 to 65534)", s)
		}
		dnet = n
		if m := strings.TrimSpace(Expand(string(cfg.MAC), v)); m != "" {
			if dadr, err = parseBACnetMAC(m); err != nil {
				return nil, fmt.Errorf("invalid address on network %d: %v", dnet, err)
			}
		}
	}
	discover := strings.TrimSpace(Expand(string(cfg.Discover), v)) == "true"
	batch := cfg.Batch
	if batch <= 0 {
		batch = bacnetDefaultBatch
	}
	if allow != nil {
		if err := allow(host); err != nil {
			return nil, err
		}
	}

	// discovery on the shared BACnet port: one at a time in this process (replies to a port several
	// sockets share reach only one of them), and only for Who-Is/I-Am
	release := func() {}
	if discover && dial == nil {
		select {
		case bacnetDiscovery <- struct{}{}:
		case <-ctx.Done():
			return nil, fmt.Errorf("BACnet discovery at %s: another discovery did not finish in time", net.JoinHostPort(host, port))
		}
		var once sync.Once
		release = func() { once.Do(func() { <-bacnetDiscovery }) }
	}
	defer func() { release() }()
	c, err := bacnetOpen(ctx, host, port, discover, dial)
	if err != nil {
		return nil, err
	}
	defer c.close()
	c.dnet, c.dadr = dnet, dadr

	res := &bacnetResult{values: map[string]string{}}
	if c.note != "" {
		res.details = append(res.details, c.note)
	}
	if discover {
		lo, hi := -1, -1
		if device >= 0 {
			lo, hi = device, device
		}
		iam, err := c.whoIs(ctx, lo, hi)
		if err != nil {
			return nil, err
		}
		device = int(iam.instance)
		res.details = append(res.details, fmt.Sprintf("I-Am: device %d at %s, vendor %d, max APDU %d", iam.instance, iam.from, iam.vendor, iam.maxAPDU))
		if c.pc != nil {
			// read the device over a socket of our own, so the shared port is free again
			if err := c.unicast(ctx); err != nil {
				return nil, c.fail(err)
			}
			release()
		}
	}

	// resolve the objects (templates may name them or leave a read out)
	var refs []bacnetRef
	for i, r := range cfg.Reads {
		where := strings.TrimSpace(Expand(r.Object, v))
		if where == "" {
			res.details = append(res.details, fmt.Sprintf("%s: skipped (no object set)", r.Name))
			continue
		}
		obj, err := parseBACnetObject(where)
		if err != nil {
			res.errors = append(res.errors, r.Name+": "+err.Error())
			continue
		}
		if obj.device {
			obj.instance = bacnetWildcard
			if device >= 0 {
				obj.instance = uint32(device)
			}
		}
		prop, err := parseBACnetProperty(string(r.Property))
		if err != nil {
			res.errors = append(res.errors, r.Name+": "+err.Error())
			continue
		}
		refs = append(refs, bacnetRef{read: i, obj: obj, prop: prop, index: r.Index})
	}

	answers := make([]*bacnetValue, len(refs))
	useRPM := batch > 1
	for start := 0; start < len(refs); start += batch {
		end := min(start+batch, len(refs))
		if useRPM {
			vals, err := c.readMultiple(ctx, refs[start:end])
			if err == nil {
				copy(answers[start:end], vals)
				continue
			}
			var be *bacnetError
			switch {
			case bacnetFallback(err):
				// the device does not support ReadPropertyMultiple (or the answer would be too long):
				// read this and all further properties one by one
				res.details = append(res.details, fmt.Sprintf("ReadPropertyMultiple refused (%v) – reading properties one by one", err))
				useRPM = false
			case errors.As(err, &be):
				// some devices fail the whole request for one unknown object or property: read this
				// batch one by one, so the other properties still count
				res.details = append(res.details, fmt.Sprintf("ReadPropertyMultiple failed (%v) – reading these %d properties one by one", err, end-start))
			default:
				return nil, c.fail(err)
			}
		}
		for i := start; i < end; i++ {
			val, err := c.readProperty(ctx, refs[i])
			var be *bacnetError
			switch {
			case errors.As(err, &be):
				answers[i] = &bacnetValue{err: be}
			case err != nil:
				return nil, c.fail(err)
			default:
				answers[i] = val
			}
		}
	}

	for i, ref := range refs {
		r := cfg.Reads[ref.read]
		where := ref.obj.String() + " " + string(r.Property)
		if r.Index != nil {
			where += "[" + strconv.Itoa(*r.Index) + "]"
		}
		a := answers[i]
		if a == nil {
			continue
		}
		if a.err != nil {
			res.errors = append(res.errors, fmt.Sprintf("%s (%s): %v", r.Name, where, a.err))
			res.details = append(res.details, fmt.Sprintf("%s (%s): %v", r.Name, where, a.err))
			continue
		}
		val, typ, err := bacnetText(a.tag, r.Bit)
		if errors.Is(err, errNull) {
			res.details = append(res.details, fmt.Sprintf("%s (%s) null", r.Name, where))
			continue
		}
		if err != nil {
			res.errors = append(res.errors, fmt.Sprintf("%s (%s): %v", r.Name, where, err))
			res.details = append(res.details, fmt.Sprintf("%s (%s): %v", r.Name, where, err))
			continue
		}
		more := ""
		if a.count > 1 {
			more = fmt.Sprintf(" (first of %d values)", a.count)
		}
		res.values[r.Name] = val
		res.details = append(res.details, fmt.Sprintf("%s (%s) %s = %s%s", r.Name, where, typ, val, more))
	}
	return res, nil
}

// bacnetFallback reports whether a ReadPropertyMultiple failure means "read one by one".
func bacnetFallback(err error) bool {
	var rej *bacnetReject
	var ab *bacnetAbort
	var be *bacnetError
	switch {
	case errors.As(err, &rej), errors.As(err, &ab):
		return true
	case errors.As(err, &be):
		return be.class == 5 // services: e.g. service-request-denied
	}
	return false
}

// ---------- transport ----------

// bacnetClient talks to one device. Unicast reads use a connected UDP socket (opened through
// dial, so the network guard applies); discovery without dial listens on a socket of its own
// that may send broadcasts and accepts the I-Am of any device on the subnet.
type bacnetClient struct {
	conn   net.Conn     // connected socket (dest fixed)
	pc     *net.UDPConn // discovery socket
	dest   *net.UDPAddr // pc only: where requests go (the target, after I-Am the device)
	addr   string       // shown in messages
	dnet   int
	dadr   []byte
	invoke byte
	note   string // shown in the test output, e.g. why discovery uses another port
}

// bacnetListenPort is the local port discovery listens on: the device's BACnet port (tests
// replace it, the simulated device holds that port itself).
var bacnetListenPort = func(port string) string { return port }

// isBroadcast reports whether ip is the limited broadcast address or the broadcast address of a
// subnet of this host (from the netmask of its interfaces).
func isBroadcast(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	if ip4.Equal(net.IPv4bcast) {
		return true
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok || n.IP.To4() == nil {
			continue
		}
		mask := n.Mask
		if len(mask) == net.IPv6len {
			mask = mask[12:]
		}
		if ones, bits := net.IPMask(mask).Size(); bits != 32 || ones > 30 {
			continue // no broadcast address in /31 and /32
		}
		b := make(net.IP, 4)
		for i := range b {
			b[i] = n.IP.To4()[i] | ^mask[i]
		}
		if b.Equal(ip4) {
			return true
		}
	}
	// a directed broadcast to a subnet this host is not part of (most often a /24)
	return ip4[3] == 255
}

// bacnetDiscovery admits one discovery on the shared BACnet port at a time.
var bacnetDiscovery = make(chan struct{}, 1)

// unicast replaces the discovery socket by a connected socket on an ephemeral port to the device
// that answered.
func (c *bacnetClient) unicast(ctx context.Context) error {
	conn, err := (&net.Dialer{}).DialContext(ctx, "udp4", c.dest.String())
	if err != nil {
		return err
	}
	_ = c.pc.Close()
	c.pc, c.conn = nil, conn
	return nil
}

func bacnetOpen(ctx context.Context, host, port string, discover bool, dial DialFunc) (*bacnetClient, error) {
	addr := net.JoinHostPort(host, port)
	if discover && dial == nil {
		dest, err := net.ResolveUDPAddr("udp4", addr)
		if err != nil {
			return nil, fmt.Errorf("BACnet device %s: %w", addr, err)
		}
		lc := net.ListenConfig{Control: func(_, _ string, rc syscall.RawConn) error {
			var serr error
			if err := rc.Control(func(fd uintptr) { serr = setBroadcast(fd) }); err != nil {
				return err
			}
			return serr
		}}
		// devices often broadcast I-Am to the BACnet port instead of answering the sender's port:
		// listen on the BACnet port (shared with other BACnet software where the system allows it)
		c := &bacnetClient{dest: dest, addr: addr}
		pc, err := lc.ListenPacket(ctx, "udp4", ":"+bacnetListenPort(port))
		if err != nil {
			c.note = fmt.Sprintf("UDP port %s not available for discovery (%v) – I-Am answers broadcast to it are missed", bacnetListenPort(port), err)
			if pc, err = lc.ListenPacket(ctx, "udp4", ":0"); err != nil {
				return nil, fmt.Errorf("BACnet discovery: %w", err)
			}
		}
		c.pc = pc.(*net.UDPConn)
		return c, nil
	}
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	conn, err := dial(ctx, "udp", addr)
	if err != nil {
		return nil, fmt.Errorf("BACnet device %s: %w", addr, err)
	}
	return &bacnetClient{conn: conn, addr: addr}, nil
}

func (c *bacnetClient) close() {
	if c.conn != nil {
		_ = c.conn.Close()
	}
	if c.pc != nil {
		_ = c.pc.Close()
	}
}

// fail turns a transport error into the message of the failed request.
func (c *bacnetClient) fail(err error) error {
	var ne net.Error
	if errors.Is(err, errBACnetTimeout) || (errors.As(err, &ne) && ne.Timeout()) {
		return fmt.Errorf("BACnet device %s: no answer (is BACnet/IP enabled on UDP port %s, and is the address right?)", c.addr, portOf(c.addr))
	}
	if strings.Contains(err.Error(), "connection refused") {
		return fmt.Errorf("BACnet device %s: port closed (is BACnet/IP enabled on this device?)", c.addr)
	}
	return fmt.Errorf("BACnet device %s: %w", c.addr, err)
}

func portOf(addr string) string {
	_, p, _ := net.SplitHostPort(addr)
	return p
}

var errBACnetTimeout = errors.New("no answer")

func (c *bacnetClient) send(pkt []byte) error {
	if c.conn != nil {
		_, err := c.conn.Write(pkt)
		return err
	}
	_, err := c.pc.WriteToUDP(pkt, c.dest)
	return err
}

// recv reads one datagram; from is the sender ("ip:port").
func (c *bacnetClient) recv(buf []byte, deadline time.Time) (int, string, error) {
	if c.conn != nil {
		_ = c.conn.SetReadDeadline(deadline)
		n, err := c.conn.Read(buf)
		return n, c.conn.RemoteAddr().String(), err
	}
	_ = c.pc.SetReadDeadline(deadline)
	n, from, err := c.pc.ReadFromUDP(buf)
	if err != nil {
		return 0, "", err
	}
	return n, from.String(), nil
}

// fromDevice reports whether a datagram comes from the device requests go to.
func (c *bacnetClient) fromDevice(from string) bool {
	if c.conn != nil {
		return true // a connected socket only receives from its peer
	}
	return from == c.dest.String()
}

// bvlc wraps an NPDU into a BACnet/IP datagram (Original-Unicast-NPDU or -Broadcast-NPDU).
func bvlc(npdu []byte, broadcast bool) []byte {
	fn := byte(0x0A)
	if broadcast {
		fn = 0x0B
	}
	out := make([]byte, 4, 4+len(npdu))
	out[0], out[1] = 0x81, fn
	binary.BigEndian.PutUint16(out[2:], uint16(4+len(npdu)))
	return append(out, npdu...)
}

// npdu builds the network layer header: expecting a reply for confirmed requests, with the
// destination network and address for devices behind a router.
func (c *bacnetClient) npdu(expectReply bool, apdu []byte) []byte {
	ctrl := byte(0)
	if expectReply {
		ctrl |= 0x04
	}
	out := []byte{0x01, ctrl}
	if c.dnet > 0 {
		out[1] |= 0x20
		out = append(out, byte(c.dnet>>8), byte(c.dnet), byte(len(c.dadr)))
		out = append(out, c.dadr...)
		out = append(out, 0xFF) // hop count
	}
	return append(out, apdu...)
}

// bacnetPacket is a received APDU with where it came from.
type bacnetPacket struct {
	apdu []byte
	from string // B/IP sender (for forwarded NPDUs the original source)
	snet int    // source network of a routed answer (0: local)
	sadr []byte
}

// parseBACnetPacket unwraps BVLC and NPDU; network layer messages give ok=false.
func parseBACnetPacket(b []byte, from string) (bacnetPacket, bool) {
	if len(b) < 6 || b[0] != 0x81 || int(binary.BigEndian.Uint16(b[2:])) != len(b) {
		return bacnetPacket{}, false
	}
	p := 4
	switch b[1] {
	case 0x0A, 0x0B: // original unicast / broadcast
	case 0x04: // forwarded by a BBMD: the original sender follows
		if len(b) < 12 {
			return bacnetPacket{}, false
		}
		from = net.JoinHostPort(net.IP(b[4:8]).String(), strconv.Itoa(int(binary.BigEndian.Uint16(b[8:10]))))
		p = 10
	default:
		return bacnetPacket{}, false
	}
	if len(b) < p+2 || b[p] != 0x01 {
		return bacnetPacket{}, false
	}
	ctrl := b[p+1]
	p += 2
	if ctrl&0x80 != 0 {
		return bacnetPacket{}, false // network layer message
	}
	out := bacnetPacket{from: from}
	if ctrl&0x20 != 0 { // destination (we are the destination; skip)
		if len(b) < p+3 {
			return bacnetPacket{}, false
		}
		p += 3 + int(b[p+2])
	}
	if ctrl&0x08 != 0 { // source network of a routed answer
		if len(b) < p+3 {
			return bacnetPacket{}, false
		}
		out.snet = int(binary.BigEndian.Uint16(b[p:]))
		l := int(b[p+2])
		if len(b) < p+3+l {
			return bacnetPacket{}, false
		}
		out.sadr = append([]byte(nil), b[p+3:p+3+l]...)
		p += 3 + l
	}
	if ctrl&0x20 != 0 {
		p++ // hop count
	}
	if len(b) <= p {
		return bacnetPacket{}, false
	}
	out.apdu = b[p:]
	return out, true
}

// bacnetConfirmedAPDU builds a confirmed request. It refuses every service other than
// ReadProperty and ReadPropertyMultiple, so the client cannot write even if a caller asked for it.
// The client does not accept segmented answers and accepts APDUs of up to 1476 bytes.
func bacnetConfirmedAPDU(invoke, service byte, data []byte) ([]byte, error) {
	if _, ok := bacnetReadServices[service]; !ok {
		return nil, fmt.Errorf("BACnet service %d refused: Ironwatch only reads (ReadProperty, ReadPropertyMultiple)", service)
	}
	return append([]byte{0x00, 0x05, invoke, service}, data...), nil
}

// bacnetWhoIsAPDU builds Who-Is, optionally limited to the device instances lo to hi.
func bacnetWhoIsAPDU(lo, hi int) []byte {
	out := []byte{0x10, bacnetServiceWhoIs}
	if lo >= 0 && hi >= lo {
		out = append(out, ctxUnsigned(0, uint32(lo))...)
		out = append(out, ctxUnsigned(1, uint32(hi))...)
	}
	return out
}

// confirmed sends a read request and returns the service data of the ComplexACK.
func (c *bacnetClient) confirmed(ctx context.Context, service byte, data []byte) ([]byte, error) {
	c.invoke++
	invoke := c.invoke
	apdu, err := bacnetConfirmedAPDU(invoke, service, data)
	if err != nil {
		return nil, err
	}
	pkt := bvlc(c.npdu(true, apdu), false)
	if len(pkt) > bacnetMaxPacket {
		return nil, fmt.Errorf("request too long")
	}
	buf := make([]byte, bacnetMaxPacket+64)
	for attempt := 0; attempt < bacnetAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, errBACnetTimeout
		}
		if err := c.send(pkt); err != nil {
			return nil, err
		}
		deadline := time.Now().Add(bacnetAttemptWait)
		if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
			deadline = dl
		}
		for {
			n, from, err := c.recv(buf, deadline)
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				break // send again
			}
			if err != nil {
				return nil, err
			}
			if !c.fromDevice(from) {
				continue
			}
			p, ok := parseBACnetPacket(buf[:n], from)
			if !ok || len(p.apdu) < 3 || (c.dnet > 0 && p.snet != 0 && p.snet != c.dnet) {
				continue
			}
			a := p.apdu
			kind := a[0] >> 4
			switch kind {
			case 0x2, 0x3, 0x5, 0x6, 0x7: // answers carry the invoke id in the second octet
			default:
				continue // e.g. an I-Am broadcast or a request of the device itself
			}
			if a[1] != invoke {
				continue
			}
			switch kind {
			case 0x3:
				if a[0]&0x08 != 0 {
					return nil, &bacnetAbort{reason: 4} // segmented although not accepted
				}
				if len(a) < 3 || a[2] != service {
					return nil, fmt.Errorf("answer to another service (%d)", a[2])
				}
				return a[3:], nil
			case 0x2:
				return nil, fmt.Errorf("unexpected simple acknowledgement")
			case 0x5:
				return nil, parseBACnetErrorPDU(a)
			case 0x6:
				return nil, &bacnetReject{reason: a[2]}
			case 0x7:
				return nil, &bacnetAbort{reason: a[2]}
			}
		}
	}
	return nil, errBACnetTimeout
}

// bacnetIAm is an I-Am answer.
type bacnetIAm struct {
	instance uint32
	maxAPDU  uint32
	vendor   uint32
	from     string
}

// whoIs asks for devices (lo..hi, or all with -1) and returns the first I-Am.
func (c *bacnetClient) whoIs(ctx context.Context, lo, hi int) (*bacnetIAm, error) {
	broadcast := c.dest != nil && isBroadcast(c.dest.IP)
	pkt := bvlc(c.npdu(false, bacnetWhoIsAPDU(lo, hi)), broadcast)
	buf := make([]byte, bacnetMaxPacket+64)
	for attempt := 0; attempt < bacnetAttempts; attempt++ {
		if ctx.Err() != nil {
			break
		}
		if err := c.send(pkt); err != nil {
			return nil, c.fail(err)
		}
		deadline := time.Now().Add(bacnetAttemptWait)
		if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
			deadline = dl
		}
		for {
			n, from, err := c.recv(buf, deadline)
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				break
			}
			if err != nil {
				return nil, c.fail(err)
			}
			p, ok := parseBACnetPacket(buf[:n], from)
			if !ok || len(p.apdu) < 2 || p.apdu[0] != 0x10 || p.apdu[1] != bacnetServiceIAm {
				continue
			}
			iam, err := parseIAm(p.apdu[2:])
			if err != nil || (lo >= 0 && (int(iam.instance) < lo || int(iam.instance) > hi)) {
				continue
			}
			iam.from = p.from
			if c.pc != nil {
				// read the device that answered (on a subnet broadcast: its own address)
				if dest, err := net.ResolveUDPAddr("udp4", p.from); err == nil {
					c.dest, c.addr = dest, p.from
				}
			}
			return iam, nil
		}
	}
	what := "any device"
	if lo >= 0 {
		what = fmt.Sprintf("device %d", lo)
	}
	return nil, fmt.Errorf("BACnet discovery at %s: no I-Am from %s (check the address, the device instance and that BACnet/IP is enabled)", c.addr, what)
}

func parseIAm(b []byte) (*bacnetIAm, error) {
	var vals []bacnetTag
	for p := 0; p < len(b) && len(vals) < 4; {
		t, next, err := readBACnetTag(b, p)
		if err != nil || t.context {
			return nil, fmt.Errorf("invalid I-Am")
		}
		vals = append(vals, t)
		p = next
	}
	if len(vals) < 4 || vals[0].num != 12 || len(vals[0].data) != 4 {
		return nil, fmt.Errorf("invalid I-Am")
	}
	id := binary.BigEndian.Uint32(vals[0].data)
	if id>>22 != 8 {
		return nil, fmt.Errorf("I-Am of a non-device object")
	}
	return &bacnetIAm{instance: id & 0x3FFFFF, maxAPDU: uintOf(vals[1].data), vendor: uintOf(vals[3].data)}, nil
}

// ---------- services ----------

func objectID(o bacnetObject) uint32 { return o.typ<<22 | o.instance&0x3FFFFF }

// readProperty reads one property with ReadProperty.
func (c *bacnetClient) readProperty(ctx context.Context, ref bacnetRef) (*bacnetValue, error) {
	data := ctxObjectID(0, objectID(ref.obj))
	data = append(data, ctxUnsigned(1, ref.prop)...)
	if ref.index != nil {
		data = append(data, ctxUnsigned(2, uint32(*ref.index))...)
	}
	ack, err := c.confirmed(ctx, bacnetServiceReadProperty, data)
	if err != nil {
		return nil, err
	}
	// [0] object, [1] property, ([2] index), [3] { values }
	p := 0
	for p < len(ack) {
		t, next, err := readBACnetTag(ack, p)
		if err != nil {
			return nil, err
		}
		if t.context && t.open && t.num == 3 {
			val, _, err := readBACnetValues(ack, next, 3)
			return val, err
		}
		p = next
	}
	return nil, fmt.Errorf("ReadProperty answer without value")
}

// readMultiple reads several properties with one ReadPropertyMultiple request; properties of
// the same object share one read access specification.
func (c *bacnetClient) readMultiple(ctx context.Context, refs []bacnetRef) ([]*bacnetValue, error) {
	var data []byte
	for i := 0; i < len(refs); {
		j := i
		data = append(data, ctxObjectID(0, objectID(refs[i].obj))...)
		data = append(data, openTag(1))
		for ; j < len(refs) && refs[j].obj == refs[i].obj; j++ {
			data = append(data, ctxUnsigned(0, refs[j].prop)...)
			if refs[j].index != nil {
				data = append(data, ctxUnsigned(1, uint32(*refs[j].index))...)
			}
		}
		data = append(data, closeTag(1))
		i = j
	}
	ack, err := c.confirmed(ctx, bacnetServiceReadPropertyMultiple, data)
	if err != nil {
		return nil, err
	}
	type key struct {
		obj   uint32
		prop  uint32
		index int64
	}
	got := map[key]*bacnetValue{}
	p := 0
	for p < len(ack) {
		// [0] object identifier, [1] { results }
		t, next, err := readBACnetTag(ack, p)
		if err != nil || !t.context || t.num != 0 || len(t.data) != 4 {
			return nil, fmt.Errorf("invalid ReadPropertyMultiple answer")
		}
		obj := binary.BigEndian.Uint32(t.data)
		if t, next, err = readBACnetTag(ack, next); err != nil || !t.open || t.num != 1 {
			return nil, fmt.Errorf("invalid ReadPropertyMultiple answer")
		}
		p = next
		for {
			t, next, err := readBACnetTag(ack, p)
			if err != nil {
				return nil, fmt.Errorf("invalid ReadPropertyMultiple answer")
			}
			if t.close && t.num == 1 {
				p = next
				break
			}
			if !t.context || t.num != 2 {
				return nil, fmt.Errorf("invalid ReadPropertyMultiple answer")
			}
			k := key{obj: obj, prop: uintOf(t.data), index: -1}
			p = next
			if t, next, err = readBACnetTag(ack, p); err == nil && t.context && !t.open && !t.close && t.num == 3 {
				k.index = int64(uintOf(t.data))
				p = next
				t, next, err = readBACnetTag(ack, p)
			}
			if err != nil || !t.open {
				return nil, fmt.Errorf("invalid ReadPropertyMultiple answer")
			}
			switch t.num {
			case 4: // value
				val, after, err := readBACnetValues(ack, next, 4)
				if err != nil {
					return nil, err
				}
				got[k], p = val, after
			case 5: // error
				class, code, after, err := readBACnetErrorPair(ack, next)
				if err != nil {
					return nil, err
				}
				if t, after2, err := readBACnetTag(ack, after); err != nil || !t.close || t.num != 5 {
					return nil, fmt.Errorf("invalid ReadPropertyMultiple answer")
				} else {
					p = after2
				}
				got[k] = &bacnetValue{err: &bacnetError{class: class, code: code}}
			default:
				return nil, fmt.Errorf("invalid ReadPropertyMultiple answer")
			}
		}
	}
	out := make([]*bacnetValue, len(refs))
	for i, r := range refs {
		k := key{obj: objectID(r.obj), prop: r.prop, index: -1}
		if r.index != nil {
			k.index = int64(*r.index)
		}
		if v, ok := got[k]; ok {
			out[i] = v
		} else if r.obj.instance == bacnetWildcard {
			// the answer names the device's real instance instead of the wildcard
			for gk, v := range got {
				if gk.obj>>22 == 8 && gk.prop == k.prop && gk.index == k.index {
					out[i] = v
					break
				}
			}
		}
		if out[i] == nil {
			out[i] = &bacnetValue{err: fmt.Errorf("missing in the answer")}
		}
	}
	return out, nil
}

// ---------- tags and values ----------

// bacnetTag is one decoded tag: an application value (num = application tag) or a context tag.
type bacnetTag struct {
	num         int
	context     bool
	open, close bool
	lvt         int // boolean value of an application boolean
	data        []byte
}

func readBACnetTag(b []byte, p int) (bacnetTag, int, error) {
	bad := fmt.Errorf("invalid BACnet encoding")
	if p >= len(b) {
		return bacnetTag{}, p, bad
	}
	first := b[p]
	p++
	t := bacnetTag{num: int(first >> 4), context: first&0x08 != 0, lvt: int(first & 0x07)}
	if t.num == 15 {
		if p >= len(b) {
			return bacnetTag{}, p, bad
		}
		t.num = int(b[p])
		p++
	}
	if t.context && t.lvt == 6 {
		t.open = true
		return t, p, nil
	}
	if t.context && t.lvt == 7 {
		t.close = true
		return t, p, nil
	}
	if !t.context && t.num == 1 { // application boolean: the value is in the tag
		return t, p, nil
	}
	l := t.lvt
	if l == 5 {
		if p >= len(b) {
			return bacnetTag{}, p, bad
		}
		l = int(b[p])
		p++
		switch l {
		case 254:
			if p+2 > len(b) {
				return bacnetTag{}, p, bad
			}
			l = int(binary.BigEndian.Uint16(b[p:]))
			p += 2
		case 255:
			if p+4 > len(b) {
				return bacnetTag{}, p, bad
			}
			l = int(binary.BigEndian.Uint32(b[p:]))
			p += 4
		}
	}
	if l < 0 || p+l > len(b) {
		return bacnetTag{}, p, bad
	}
	t.data = b[p : p+l]
	return t, p + l, nil
}

// readBACnetValues reads the values up to the closing tag num; it keeps the first application
// value and counts them. Constructed values (nested context tags) count but are not decoded.
func readBACnetValues(b []byte, p, num int) (*bacnetValue, int, error) {
	val := &bacnetValue{tag: bacnetTag{num: -1}}
	depth := 0
	for {
		t, next, err := readBACnetTag(b, p)
		if err != nil {
			return nil, p, err
		}
		p = next
		switch {
		case t.close && depth == 0:
			if t.num != num {
				return nil, p, fmt.Errorf("invalid BACnet encoding")
			}
			return val, p, nil
		case t.open:
			if depth == 0 {
				val.count++
			}
			depth++
		case t.close:
			depth--
		case depth == 0 && !t.context:
			if val.count == 0 {
				val.tag = t
			}
			val.count++
		case depth == 0:
			val.count++
		}
	}
}

func readBACnetErrorPair(b []byte, p int) (class, code uint32, next int, err error) {
	t1, p1, err := readBACnetTag(b, p)
	if err != nil {
		return 0, 0, p, err
	}
	t2, p2, err := readBACnetTag(b, p1)
	if err != nil {
		return 0, 0, p, err
	}
	return uintOf(t1.data), uintOf(t2.data), p2, nil
}

func parseBACnetErrorPDU(a []byte) error {
	// error class and code follow invoke id and service; RPM wraps them in [0] { … }
	p := 3
	if t, next, err := readBACnetTag(a, p); err == nil && t.open {
		p = next
	}
	class, code, _, err := readBACnetErrorPair(a, p)
	if err != nil {
		return fmt.Errorf("invalid BACnet error answer")
	}
	return &bacnetError{class: class, code: code}
}

func uintOf(b []byte) uint32 {
	var n uint32
	for _, x := range b {
		n = n<<8 | uint32(x)
	}
	return n
}

func encodeUnsigned(v uint32) []byte {
	switch {
	case v < 1<<8:
		return []byte{byte(v)}
	case v < 1<<16:
		return []byte{byte(v >> 8), byte(v)}
	case v < 1<<24:
		return []byte{byte(v >> 16), byte(v >> 8), byte(v)}
	}
	return []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
}

func ctxUnsigned(num int, v uint32) []byte {
	data := encodeUnsigned(v)
	return append([]byte{byte(num<<4) | 0x08 | byte(len(data))}, data...)
}

func ctxObjectID(num int, id uint32) []byte {
	return []byte{byte(num<<4) | 0x08 | 4, byte(id >> 24), byte(id >> 16), byte(id >> 8), byte(id)}
}

func openTag(num int) byte  { return byte(num<<4) | 0x0E }
func closeTag(num int) byte { return byte(num<<4) | 0x0F }

// bacnetText turns an application value into the text a metric reads and names its type.
func bacnetText(t bacnetTag, bit *int) (string, string, error) {
	if t.num < 0 {
		return "", "", fmt.Errorf("constructed value – not supported")
	}
	if bit != nil && t.num != 8 {
		return "", "", fmt.Errorf("bit only for bit strings such as status-flags")
	}
	switch t.num {
	case 0:
		return "", "null", errNull
	case 1:
		return strconv.Itoa(t.lvt & 1), "boolean", nil
	case 2:
		if len(t.data) == 0 || len(t.data) > 8 {
			return "", "", fmt.Errorf("invalid unsigned")
		}
		var n uint64
		for _, x := range t.data {
			n = n<<8 | uint64(x)
		}
		return strconv.FormatUint(n, 10), "unsigned", nil
	case 3:
		if len(t.data) == 0 || len(t.data) > 8 {
			return "", "", fmt.Errorf("invalid signed")
		}
		n := int64(int8(t.data[0]))
		for _, x := range t.data[1:] {
			n = n<<8 | int64(x)
		}
		return strconv.FormatInt(n, 10), "signed", nil
	case 4:
		if len(t.data) != 4 {
			return "", "", fmt.Errorf("invalid real")
		}
		f := float64(math.Float32frombits(binary.BigEndian.Uint32(t.data)))
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return "", "", fmt.Errorf("not a finite number")
		}
		return strconv.FormatFloat(f, 'f', -1, 32), "real", nil
	case 5:
		if len(t.data) != 8 {
			return "", "", fmt.Errorf("invalid double")
		}
		f := math.Float64frombits(binary.BigEndian.Uint64(t.data))
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return "", "", fmt.Errorf("not a finite number")
		}
		return strconv.FormatFloat(f, 'f', -1, 64), "double", nil
	case 6:
		return hex.EncodeToString(t.data), "octet string", nil
	case 7:
		s, err := bacnetString(t.data)
		return s, "character string", err
	case 8:
		if len(t.data) < 1 || len(t.data) > 5 {
			return "", "", fmt.Errorf("invalid bit string")
		}
		unused := int(t.data[0])
		bits := (len(t.data)-1)*8 - unused
		var n uint64
		for i := 0; i < bits; i++ {
			if t.data[1+i/8]&(0x80>>(i%8)) != 0 {
				n |= 1 << i
			}
		}
		if bit != nil {
			if *bit >= bits {
				return "", "", fmt.Errorf("bit %d: the bit string has %d bits", *bit, bits)
			}
			return strconv.FormatUint((n>>*bit)&1, 10), "bit string", nil
		}
		return strconv.FormatUint(n, 10), "bit string", nil
	case 9:
		if len(t.data) == 0 || len(t.data) > 4 {
			return "", "", fmt.Errorf("invalid enumerated")
		}
		return strconv.FormatUint(uint64(uintOf(t.data)), 10), "enumerated", nil
	case 12:
		if len(t.data) != 4 {
			return "", "", fmt.Errorf("invalid object identifier")
		}
		id := binary.BigEndian.Uint32(t.data)
		return bacnetObject{typ: id >> 22, instance: id & 0x3FFFFF}.String(), "object identifier", nil
	}
	return "", "", fmt.Errorf("data type %d (date, time) not supported", t.num)
}

// bacnetString decodes a character string: UTF-8, UCS-2 (big endian) or ISO 8859-1.
func bacnetString(b []byte) (string, error) {
	if len(b) == 0 {
		return "", fmt.Errorf("invalid character string")
	}
	body := b[1:]
	var s string
	switch b[0] {
	case 0: // UTF-8 (also ANSI X3.4)
		s = string(body)
	case 4: // UCS-2
		u := make([]uint16, len(body)/2)
		for i := range u {
			u[i] = binary.BigEndian.Uint16(body[2*i:])
		}
		s = string(utf16.Decode(u))
	case 5: // ISO 8859-1
		r := make([]rune, len(body))
		for i, x := range body {
			r[i] = rune(x)
		}
		s = string(r)
	default:
		return "", fmt.Errorf("character set %d not supported", b[0])
	}
	return strings.TrimSpace(strings.TrimRight(s, "\x00")), nil
}

// ---------- errors ----------

// bacnetError is an error the device reported (Error-PDU or a property error of RPM).
type bacnetError struct{ class, code uint32 }

func (e *bacnetError) Error() string {
	class := map[uint32]string{0: "device", 1: "object", 2: "property", 3: "resources", 4: "security", 5: "services", 7: "communication"}[e.class]
	code := map[uint32]string{
		2: "configuration in progress", 3: "device busy", 9: "invalid data type", 17: "no objects of this type",
		27: "read access denied", 29: "service request denied", 30: "timeout", 31: "unknown object",
		32: "unknown property", 36: "unsupported object type", 42: "invalid array index",
	}[e.code]
	if class == "" {
		class = "class " + strconv.Itoa(int(e.class))
	}
	if code == "" {
		code = "code " + strconv.Itoa(int(e.code))
	}
	return code + " (" + class + " error)"
}

type bacnetReject struct{ reason byte }

func (e *bacnetReject) Error() string {
	text := map[byte]string{1: "buffer overflow", 2: "inconsistent parameters", 3: "invalid parameter data type", 4: "invalid tag",
		5: "missing required parameter", 6: "parameter out of range", 7: "too many arguments", 8: "undefined enumeration", 9: "unrecognized service"}[e.reason]
	if text == "" {
		text = "reason " + strconv.Itoa(int(e.reason))
	}
	return "rejected: " + text
}

type bacnetAbort struct{ reason byte }

func (e *bacnetAbort) Error() string {
	text := map[byte]string{1: "buffer overflow", 2: "invalid APDU in this state", 3: "preempted by higher priority task",
		4: "segmentation not supported (answer too long)", 8: "application exceeded reply time", 9: "out of resources", 11: "APDU too long"}[e.reason]
	if text == "" {
		text = "reason " + strconv.Itoa(int(e.reason))
	}
	return "aborted: " + text
}
