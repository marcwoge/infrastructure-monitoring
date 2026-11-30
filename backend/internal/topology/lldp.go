// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

// Package topology reads the neighbours of network devices (LLDP, CDP) and assembles the topology map from them,
// the dependencies used for follow-on faults (hypervisor → guest, site collector → device, set by an
// administrator), network discovery results and links drawn by hand.
package topology

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gosnmp/gosnmp"
)

// Read-only SNMP tables: LLDP-MIB (IEEE 802.1AB) and CISCO-CDP-MIB.
const (
	oidLLDPLocPort  = "1.0.8802.1.1.2.1.3.7.1"   // lldpLocPortTable: .3 lldpLocPortId, .4 lldpLocPortDesc
	oidLLDPRem      = "1.0.8802.1.1.2.1.4.1.1"   // lldpRemTable
	oidLLDPRemAddr  = "1.0.8802.1.1.2.1.4.2.1.3" // lldpRemManAddrIfSubtype (the address is in the index)
	oidCDPCache     = "1.3.6.1.4.1.9.9.23.1.2.1.1"
	oidIfName       = "1.3.6.1.2.1.31.1.1.1.1"
	oidIfDescr      = "1.3.6.1.2.1.2.2.1.2"
	maxNeighbors    = 1024
	maxWalkedValues = 50000
)

// Protocols a neighbour was learnt by.
const (
	ProtoLLDP = "lldp"
	ProtoCDP  = "cdp"
)

// Neighbor is a device seen on a port of the walked device.
type Neighbor struct {
	Protocol  string `json:"protocol"`            // lldp or cdp
	LocalPort string `json:"localPort,omitempty"` // port of the walked device (name or description)
	ChassisID string `json:"chassisId,omitempty"` // MAC address (aa:bb:…), address or text
	PortID    string `json:"portId,omitempty"`    // port of the neighbour
	PortDesc  string `json:"portDesc,omitempty"`
	SysName   string `json:"sysName,omitempty"`
	SysDescr  string `json:"sysDescr,omitempty"`
	MgmtAddr  string `json:"mgmtAddr,omitempty"` // management address (IPv4/IPv6)
}

// Walker walks an SNMP subtree; *gosnmp.GoSNMP via WalkerOf, recorded walks in tests.
type Walker interface {
	Walk(root string, fn gosnmp.WalkFunc) error
}

type snmpWalker struct{ g *gosnmp.GoSNMP }

func (w snmpWalker) Walk(root string, fn gosnmp.WalkFunc) error {
	if w.g.Version == gosnmp.Version1 {
		return w.g.Walk(root, fn)
	}
	return w.g.BulkWalk(root, fn)
}

// WalkerOf wraps a connected gosnmp client (GETBULK for v2c/v3, GETNEXT for v1).
func WalkerOf(g *gosnmp.GoSNMP) Walker { return snmpWalker{g} }

// Credential is the SNMP access to a device (the fields of agentcfg.SNMPAuth).
type Credential struct {
	Version      string `json:"version"` // 1, 2c or 3
	Community    string `json:"community,omitempty"`
	Username     string `json:"username,omitempty"`
	AuthProtocol string `json:"authProtocol,omitempty"`
	AuthPassword string `json:"authPassword,omitempty"`
	PrivProtocol string `json:"privProtocol,omitempty"`
	PrivPassword string `json:"privPassword,omitempty"`
}

// Target is a device to read the neighbours of.
type Target struct {
	Device  int64      `json:"device"`
	Name    string     `json:"name"`
	Address string     `json:"address"` // host or host:port
	SNMP    Credential `json:"snmp"`
}

// Result is what a walk found on one device; Error is set when the device could not be read.
type Result struct {
	Device    int64      `json:"device"`
	Neighbors []Neighbor `json:"neighbors"`
	Error     string     `json:"error,omitempty"`
}

// Job is what Ironwatch hands to a site collector: the devices due for a walk.
type Job struct {
	Targets []Target `json:"targets"`
}

// Report is what a site collector sends back.
type Report struct {
	Results []Result `json:"results"`
}

// WalkTimeout limits the walk of one device.
const WalkTimeout = 60 * time.Second

var (
	authProtocols = map[string]gosnmp.SnmpV3AuthProtocol{
		"MD5": gosnmp.MD5, "SHA": gosnmp.SHA, "SHA224": gosnmp.SHA224, "SHA256": gosnmp.SHA256, "SHA384": gosnmp.SHA384, "SHA512": gosnmp.SHA512,
	}
	privProtocols = map[string]gosnmp.SnmpV3PrivProtocol{
		"DES": gosnmp.DES, "AES": gosnmp.AES, "AES192": gosnmp.AES192, "AES256": gosnmp.AES256, "AES192C": gosnmp.AES192C, "AES256C": gosnmp.AES256C,
	}
)

// Client builds an SNMP client for a device; host is the (checked) address to connect to.
func Client(ctx context.Context, host string, port uint16, c Credential) (*gosnmp.GoSNMP, error) {
	g := &gosnmp.GoSNMP{Target: host, Port: port, Transport: "udp", Context: ctx, Timeout: 5 * time.Second, Retries: 1,
		MaxOids: gosnmp.MaxOids, MaxRepetitions: 20}
	switch strings.ToLower(strings.TrimSpace(c.Version)) {
	case "1", "v1":
		g.Version = gosnmp.Version1
	case "", "2", "2c", "v2c":
		g.Version = gosnmp.Version2c
	case "3", "v3":
		g.Version = gosnmp.Version3
	default:
		return nil, fmt.Errorf("unknown SNMP version %q", c.Version)
	}
	if g.Version != gosnmp.Version3 {
		g.Community = c.Community
		if g.Community == "" {
			g.Community = "public"
		}
		return g, nil
	}
	usm := &gosnmp.UsmSecurityParameters{UserName: strings.TrimSpace(c.Username)}
	if usm.UserName == "" {
		return nil, errors.New("SNMPv3 needs a user")
	}
	g.MsgFlags = gosnmp.NoAuthNoPriv
	if c.AuthPassword != "" {
		p, ok := authProtocols[strings.ToUpper(orDefault(c.AuthProtocol, "SHA"))]
		if !ok {
			return nil, fmt.Errorf("unknown SNMPv3 authentication protocol %q", c.AuthProtocol)
		}
		usm.AuthenticationProtocol, usm.AuthenticationPassphrase = p, c.AuthPassword
		g.MsgFlags = gosnmp.AuthNoPriv
		if c.PrivPassword != "" {
			p, ok := privProtocols[strings.ToUpper(orDefault(c.PrivProtocol, "AES"))]
			if !ok {
				return nil, fmt.Errorf("unknown SNMPv3 privacy protocol %q", c.PrivProtocol)
			}
			usm.PrivacyProtocol, usm.PrivacyPassphrase = p, c.PrivPassword
			g.MsgFlags = gosnmp.AuthPriv
		}
	}
	g.SecurityModel = gosnmp.UserSecurityModel
	g.SecurityParameters = usm
	return g, nil
}

func orDefault(v, d string) string {
	if v = strings.TrimSpace(v); v == "" {
		return d
	}
	return v
}

// SplitAddress splits "host" or "host:port" (default port 161).
func SplitAddress(addr string) (string, uint16, error) {
	addr = strings.TrimSpace(addr)
	host, port := addr, "161"
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		return ap.Addr().String(), ap.Port(), nil
	}
	if i := strings.LastIndex(addr, ":"); i > 0 && !strings.Contains(addr[:i], ":") {
		host, port = addr[:i], addr[i+1:]
	}
	host = strings.Trim(host, "[]")
	p, err := strconv.ParseUint(port, 10, 16)
	if host == "" || strings.ContainsAny(host, " /?#@") || err != nil || p == 0 {
		return "", 0, fmt.Errorf("invalid SNMP address %q", addr)
	}
	return host, uint16(p), nil
}

// Walk connects to a device and reads its neighbours; check (optional) vets the address before credentials are sent.
func Walk(ctx context.Context, t Target, check func(ctx context.Context, host string) (string, error)) Result {
	res := Result{Device: t.Device, Neighbors: []Neighbor{}}
	ctx, cancel := context.WithTimeout(ctx, WalkTimeout)
	defer cancel()
	host, port, err := SplitAddress(t.Address)
	if err == nil && check != nil {
		host, err = check(ctx, host)
	}
	var g *gosnmp.GoSNMP
	if err == nil {
		g, err = Client(ctx, host, port, t.SNMP)
	}
	if err == nil {
		err = g.Connect()
	}
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer func() { _ = g.Conn.Close() }()
	res.Neighbors, err = Collect(WalkerOf(g))
	if err != nil {
		res.Error = err.Error()
	}
	return res
}

// table collects the values of an SNMP subtree: column → row index → value.
type table map[string]map[string]gosnmp.SnmpPDU

var errTooLarge = errors.New("too many values")

func walkTable(w Walker, root string, count *int) (table, error) {
	t := table{}
	prefix := "." + root + "."
	err := w.Walk(root, func(p gosnmp.SnmpPDU) error {
		if p.Type == gosnmp.NoSuchObject || p.Type == gosnmp.NoSuchInstance || p.Type == gosnmp.EndOfMibView {
			return nil
		}
		name := p.Name
		if !strings.HasPrefix(name, ".") {
			name = "." + name
		}
		if !strings.HasPrefix(name, prefix) {
			return nil
		}
		*count++
		if *count > maxWalkedValues {
			return errTooLarge
		}
		col, idx, _ := strings.Cut(strings.TrimPrefix(name, prefix), ".")
		if t[col] == nil {
			t[col] = map[string]gosnmp.SnmpPDU{}
		}
		t[col][idx] = p
		return nil
	})
	return t, err
}

// walkColumn collects the values of one column: row index → value.
func walkColumn(w Walker, root string, count *int) (map[string]gosnmp.SnmpPDU, error) {
	t, err := walkTable(w, root, count)
	out := map[string]gosnmp.SnmpPDU{}
	for first, rows := range t {
		for rest, p := range rows {
			idx := first
			if rest != "" {
				idx += "." + rest
			}
			out[idx] = p
		}
	}
	return out, err
}

// Collect reads LLDP neighbours and, when the device speaks it, CDP neighbours. A device that knows neither MIB
// has no neighbours (no error).
func Collect(w Walker) ([]Neighbor, error) {
	count := 0
	rem, err := walkTable(w, oidLLDPRem, &count)
	if err != nil {
		return nil, fmt.Errorf("LLDP: %w", err)
	}
	var out []Neighbor
	if len(rem) > 0 {
		loc, err := walkTable(w, oidLLDPLocPort, &count)
		if err != nil {
			return nil, fmt.Errorf("LLDP: %w", err)
		}
		addrs, err := walkColumn(w, oidLLDPRemAddr, &count)
		if err != nil {
			addrs = nil // optional
		}
		out = append(out, parseLLDP(rem, loc, addrs)...)
	}
	cdp, err := walkTable(w, oidCDPCache, &count)
	if err == nil && len(cdp) > 0 {
		ifNames, _ := walkColumn(w, oidIfName, &count)
		if len(ifNames) == 0 {
			ifNames, _ = walkColumn(w, oidIfDescr, &count)
		}
		out = append(out, parseCDP(cdp, ifNames)...)
	}
	if len(out) > maxNeighbors {
		out = out[:maxNeighbors]
	}
	if out == nil {
		out = []Neighbor{}
	}
	return out, nil
}

// parseLLDP: lldpRemTable rows are indexed by timeMark.localPortNum.remIndex; the local port table by localPortNum.
func parseLLDP(rem, loc table, addrs map[string]gosnmp.SnmpPDU) []Neighbor {
	type row struct{ port, idx string }
	mgmt := map[row]string{}
	// lldpRemManAddrIfSubtype rows: timeMark.localPort.remIndex.addrSubtype.len.addr…; IPv4 preferred
	var addrKeys []string
	for idx := range addrs {
		addrKeys = append(addrKeys, idx)
	}
	sortIndexes(addrKeys)
	for _, idx := range addrKeys {
		parts := strings.Split(idx, ".")
		if len(parts) < 5 {
			continue
		}
		r := row{parts[1], parts[2]}
		if a := indexAddress(parts[3:]); a != "" && mgmt[r] == "" {
			mgmt[r] = a
		}
	}
	var keys []string
	for idx := range rem["9"] {
		keys = append(keys, idx)
	}
	for idx := range rem["5"] {
		if _, ok := rem["9"][idx]; !ok {
			keys = append(keys, idx)
		}
	}
	sortIndexes(keys)
	seen := map[string]bool{}
	var out []Neighbor
	for _, idx := range keys {
		parts := strings.Split(idx, ".")
		if len(parts) != 3 {
			continue
		}
		port, remIdx := parts[1], parts[2]
		n := Neighbor{Protocol: ProtoLLDP}
		n.LocalPort = text(loc["3"][port])
		if d := text(loc["4"][port]); d != "" && (n.LocalPort == "" || looksLikeMAC(n.LocalPort)) {
			n.LocalPort = d
		}
		if n.LocalPort == "" {
			n.LocalPort = port
		}
		n.ChassisID = typedID(rem["5"][idx], intOf(rem["4"][idx]), 4, 5)
		n.PortID = typedID(rem["7"][idx], intOf(rem["6"][idx]), 3, 4)
		n.PortDesc = text(rem["8"][idx])
		n.SysName = text(rem["9"][idx])
		n.SysDescr = clip(text(rem["10"][idx]), 512)
		n.MgmtAddr = mgmt[row{port, remIdx}]
		if n.ChassisID == "" && n.SysName == "" {
			continue
		}
		// a row may appear under several time marks while the agent ages it out
		k := n.LocalPort + "|" + n.ChassisID + "|" + n.PortID
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, n)
	}
	return out
}

// parseCDP: cdpCacheTable rows are indexed by ifIndex.deviceIndex; .4 address, .6 device ID, .7 port, .8 platform.
func parseCDP(cdp table, ifNames map[string]gosnmp.SnmpPDU) []Neighbor {
	var keys []string
	for idx := range cdp["6"] {
		keys = append(keys, idx)
	}
	sortIndexes(keys)
	var out []Neighbor
	for _, idx := range keys {
		ifIndex, _, _ := strings.Cut(idx, ".")
		n := Neighbor{Protocol: ProtoCDP, SysName: text(cdp["6"][idx]), PortID: text(cdp["7"][idx]), SysDescr: clip(text(cdp["8"][idx]), 512)}
		n.LocalPort = text(ifNames[ifIndex])
		if n.LocalPort == "" {
			n.LocalPort = ifIndex
		}
		if b := octets(cdp["4"][idx]); len(b) == 4 && intOf(cdp["3"][idx]) == 1 {
			n.MgmtAddr = netip.AddrFrom4([4]byte(b)).String()
		}
		// device IDs may carry a serial number in brackets ("sw01(FOC1234X0AB)")
		if i := strings.IndexByte(n.SysName, '('); i > 0 && strings.HasSuffix(n.SysName, ")") {
			n.SysName = n.SysName[:i]
		}
		if n.SysName == "" {
			continue
		}
		out = append(out, n)
	}
	return out
}

// indexAddress decodes "subtype.len.b1.b2…" of a management address index (1 = IPv4, 2 = IPv6).
func indexAddress(p []string) string {
	if len(p) < 2 {
		return ""
	}
	sub, _ := strconv.Atoi(p[0])
	l, err := strconv.Atoi(p[1])
	if err != nil || l != len(p)-2 {
		return ""
	}
	b := make([]byte, 0, l)
	for _, s := range p[2:] {
		v, err := strconv.Atoi(s)
		if err != nil || v < 0 || v > 255 {
			return ""
		}
		b = append(b, byte(v))
	}
	switch {
	case sub == 1 && l == 4:
		return netip.AddrFrom4([4]byte(b)).String()
	case sub == 2 && l == 16:
		return netip.AddrFrom16([16]byte(b)).String()
	}
	return ""
}

// typedID formats a chassis or port ID by its subtype: a MAC address for macSub, an address for netSub
// (IANA family byte first), otherwise text (or hex when not printable).
func typedID(p gosnmp.SnmpPDU, subtype, macSub, netSub int) string {
	b := octets(p)
	if len(b) == 0 {
		return ""
	}
	switch {
	case subtype == macSub && len(b) == 6:
		return formatMAC(b)
	case subtype == netSub && len(b) == 5 && b[0] == 1:
		return netip.AddrFrom4([4]byte(b[1:])).String()
	case subtype == netSub && len(b) == 17 && b[0] == 2:
		return netip.AddrFrom16([16]byte(b[1:])).String()
	}
	if printable(b) {
		return clip(string(b), 255)
	}
	if len(b) == 6 {
		return formatMAC(b)
	}
	return clip(fmt.Sprintf("%x", b), 255)
}

func formatMAC(b []byte) string {
	parts := make([]string, len(b))
	for i, v := range b {
		parts[i] = fmt.Sprintf("%02x", v)
	}
	return strings.Join(parts, ":")
}

func octets(p gosnmp.SnmpPDU) []byte {
	switch v := p.Value.(type) {
	case []byte:
		return v
	case string:
		return []byte(v)
	}
	return nil
}

func intOf(p gosnmp.SnmpPDU) int {
	if p.Value == nil {
		return 0
	}
	return int(gosnmp.ToBigInt(p.Value).Int64())
}

// text is the printable text of a value ("" for binary data).
func text(p gosnmp.SnmpPDU) string {
	b := octets(p)
	if b == nil {
		if p.Value == nil {
			return ""
		}
		return fmt.Sprint(p.Value)
	}
	b = []byte(strings.TrimRight(string(b), "\x00"))
	if !printable(b) {
		return ""
	}
	return clip(string(b), 255)
}

func printable(b []byte) bool {
	if !utf8.Valid(b) {
		return false
	}
	for _, r := range string(b) {
		if !unicode.IsPrint(r) && r != '\t' && r != '\n' && r != '\r' {
			return false
		}
	}
	return true
}

func looksLikeMAC(s string) bool {
	return len(s) == 17 && strings.Count(s, ":") == 5
}

// clip shortens text to n bytes of valid UTF-8 and folds line breaks.
func clip(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	for len(s) > n {
		_, size := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-size]
	}
	return s
}

// sortIndexes orders OID indexes numerically.
func sortIndexes(keys []string) {
	sort.Slice(keys, func(i, j int) bool {
		a, b := strings.Split(keys[i], "."), strings.Split(keys[j], ".")
		for k := 0; k < len(a) && k < len(b); k++ {
			x, _ := strconv.Atoi(a[k])
			y, _ := strconv.Atoi(b[k])
			if x != y {
				return x < y
			}
		}
		return len(a) < len(b)
	})
}

// NormalizeMAC formats a MAC address as aa:bb:cc:dd:ee:ff ("" if it is none).
func NormalizeMAC(s string) string {
	h := strings.NewReplacer(":", "", "-", "", ".", "", " ", "").Replace(strings.ToLower(strings.TrimSpace(s)))
	if len(h) != 12 {
		return ""
	}
	for _, c := range h {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return ""
		}
	}
	return h[0:2] + ":" + h[2:4] + ":" + h[4:6] + ":" + h[6:8] + ":" + h[8:10] + ":" + h[10:12]
}
