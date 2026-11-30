// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package discovery

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gosnmp/gosnmp"
)

// SystemNetwork is the real network of the collector. ICMP needs a raw socket (root or CAP_NET_RAW, which the
// runner container has by default); the ARP table is read from /proc/net/arp (Linux).
type SystemNetwork struct {
	// ARPFile overrides /proc/net/arp (tests).
	ARPFile string
	// PingWait is how long replies are awaited after the last echo request (default 2 s).
	PingWait time.Duration
}

var _ Network = (*SystemNetwork)(nil)

// Ping sends ICMP echo requests from one raw socket and collects the replies.
func (n *SystemNetwork) Ping(ctx context.Context, targets []netip.Addr, wait func(context.Context) error) (map[netip.Addr]bool, error) {
	c, err := net.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return nil, err
	}
	defer c.Close()
	id := uint16(os.Getpid() & 0xffff)
	replied := map[netip.Addr]bool{}
	var mu sync.Mutex
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 1500)
		for {
			k, from, err := c.ReadFrom(buf)
			if err != nil {
				return // closed after the wait below
			}
			msg := buf[:k]
			// raw IPv4 sockets may deliver the IP header too
			if k >= 20 && msg[0]>>4 == 4 {
				hl := int(msg[0]&0x0f) * 4
				if hl >= 20 && hl < k {
					msg = msg[hl:]
				}
			}
			if len(msg) < 8 || msg[0] != 0 || binary.BigEndian.Uint16(msg[4:6]) != id {
				continue // not an echo reply to us
			}
			if ia, ok := from.(*net.IPAddr); ok {
				if a, ok := netip.AddrFromSlice(ia.IP); ok {
					mu.Lock()
					replied[a.Unmap()] = true
					mu.Unlock()
				}
			}
		}
	}()
	for i, a := range targets {
		if wait(ctx) != nil {
			break
		}
		_, _ = c.WriteTo(echoRequest(id, uint16(i)), &net.IPAddr{IP: a.AsSlice()})
	}
	pw := n.PingWait
	if pw == 0 {
		pw = 2 * time.Second
	}
	select {
	case <-ctx.Done():
	case <-time.After(pw):
	}
	_ = c.Close()
	<-done
	mu.Lock()
	defer mu.Unlock()
	return replied, nil
}

// echoRequest builds an ICMP echo request (type 8).
func echoRequest(id, seq uint16) []byte {
	b := make([]byte, 8, 8+9)
	b[0] = 8
	binary.BigEndian.PutUint16(b[4:], id)
	binary.BigEndian.PutUint16(b[6:], seq)
	b = append(b, "ironwatch"...)
	binary.BigEndian.PutUint16(b[2:], checksum(b))
	return b
}

func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// Connect tries a TCP connection.
func (n *SystemNetwork) Connect(ctx context.Context, ip netip.Addr, port int, timeout time.Duration) ConnState {
	d := net.Dialer{Timeout: timeout}
	c, err := d.DialContext(ctx, "tcp", netip.AddrPortFrom(ip, uint16(port)).String())
	if err == nil {
		_ = c.Close()
		return ConnOpen
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return ConnRefused
	}
	return ConnSilent
}

// Neighbors reads the ARP table.
func (n *SystemNetwork) Neighbors() (map[netip.Addr]string, error) {
	path := n.ARPFile
	if path == "" {
		path = "/proc/net/arp"
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return parseARP(f)
}

// parseARP reads /proc/net/arp: "IP address  HW type  Flags  HW address  Mask  Device"; flag 0x2 = complete.
func parseARP(r io.Reader) (map[netip.Addr]string, error) {
	out := map[netip.Addr]string{}
	sc := bufio.NewScanner(r)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		f := strings.Fields(sc.Text())
		if len(f) < 4 {
			continue
		}
		a, err := netip.ParseAddr(f[0])
		if err != nil {
			continue
		}
		flags, err := strconv.ParseUint(strings.TrimPrefix(f[2], "0x"), 16, 32)
		if err != nil || flags&0x2 == 0 {
			continue
		}
		if mac := NormalizeMAC(f[3]); mac != "" {
			out[a] = mac
		}
	}
	return out, sc.Err()
}

// LookupAddr returns the first reverse DNS name of ip ("" = none).
func (n *SystemNetwork) LookupAddr(ctx context.Context, ip netip.Addr) string {
	names, err := net.DefaultResolver.LookupAddr(ctx, ip.String())
	if err != nil || len(names) == 0 {
		return ""
	}
	return strings.TrimSuffix(names[0], ".")
}

var (
	authProtocols = map[string]gosnmp.SnmpV3AuthProtocol{
		"MD5": gosnmp.MD5, "SHA": gosnmp.SHA, "SHA224": gosnmp.SHA224, "SHA256": gosnmp.SHA256, "SHA384": gosnmp.SHA384, "SHA512": gosnmp.SHA512,
	}
	privProtocols = map[string]gosnmp.SnmpV3PrivProtocol{
		"DES": gosnmp.DES, "AES": gosnmp.AES, "AES192": gosnmp.AES192, "AES256": gosnmp.AES256, "AES192C": gosnmp.AES192C, "AES256C": gosnmp.AES256C,
	}
)

const (
	oidSysDescr    = ".1.3.6.1.2.1.1.1.0"
	oidSysObjectID = ".1.3.6.1.2.1.1.2.0"
	oidSysName     = ".1.3.6.1.2.1.1.5.0"
)

// CheckCredential reports whether a credential is complete (version, community or user, known protocols).
func CheckCredential(c SNMPCredential) error {
	_, err := snmpClient(context.Background(), netip.MustParseAddr("192.0.2.1"), c, time.Second)
	return err
}

func snmpClient(ctx context.Context, ip netip.Addr, c SNMPCredential, timeout time.Duration) (*gosnmp.GoSNMP, error) {
	g := &gosnmp.GoSNMP{Target: ip.String(), Port: 161, Transport: "udp", Context: ctx, Timeout: timeout, Retries: 0, MaxOids: 3}
	switch strings.ToLower(strings.TrimSpace(c.Version)) {
	case "1", "v1":
		g.Version = gosnmp.Version1
	case "", "2", "2c", "v2c":
		g.Version = gosnmp.Version2c
	case "3", "v3":
		g.Version = gosnmp.Version3
	default:
		return nil, fmt.Errorf("unknown SNMP version %q (1, 2c or 3)", c.Version)
	}
	if g.Version != gosnmp.Version3 {
		g.Community = c.Community
		if g.Community == "" {
			return nil, errors.New("community missing")
		}
		return g, nil
	}
	usm := &gosnmp.UsmSecurityParameters{UserName: strings.TrimSpace(c.User)}
	if usm.UserName == "" {
		return nil, errors.New("SNMPv3 needs a user")
	}
	g.MsgFlags = gosnmp.NoAuthNoPriv
	if c.AuthPassword != "" {
		name := strings.ToUpper(strings.TrimSpace(c.AuthProtocol))
		if name == "" {
			name = "SHA"
		}
		p, ok := authProtocols[name]
		if !ok {
			return nil, fmt.Errorf("unknown SNMPv3 authentication protocol %q", name)
		}
		usm.AuthenticationProtocol, usm.AuthenticationPassphrase = p, c.AuthPassword
		g.MsgFlags = gosnmp.AuthNoPriv
		if c.PrivPassword != "" {
			name := strings.ToUpper(strings.TrimSpace(c.PrivProtocol))
			if name == "" {
				name = "AES"
			}
			p, ok := privProtocols[name]
			if !ok {
				return nil, fmt.Errorf("unknown SNMPv3 privacy protocol %q", name)
			}
			usm.PrivacyProtocol, usm.PrivacyPassphrase = p, c.PrivPassword
			g.MsgFlags = gosnmp.AuthPriv
		}
	} else if c.PrivPassword != "" {
		return nil, errors.New("SNMPv3 encryption needs an authentication password")
	}
	g.SecurityModel = gosnmp.UserSecurityModel
	g.SecurityParameters = usm
	g.ContextName = c.Context
	return g, nil
}

// SNMP reads sysDescr, sysObjectID and sysName.
func (n *SystemNetwork) SNMP(ctx context.Context, ip netip.Addr, c SNMPCredential, timeout time.Duration) (*SNMPIdentity, error) {
	g, err := snmpClient(ctx, ip, c, timeout)
	if err != nil {
		return nil, err
	}
	if err := g.Connect(); err != nil {
		return nil, err
	}
	defer g.Conn.Close()
	res, err := g.Get([]string{oidSysDescr, oidSysObjectID, oidSysName})
	if err != nil {
		return nil, err
	}
	if res.Error != gosnmp.NoError {
		return nil, fmt.Errorf("SNMP error %v", res.Error)
	}
	id := &SNMPIdentity{}
	for _, v := range res.Variables {
		var s string
		switch val := v.Value.(type) {
		case []byte:
			s = string(val)
		case string:
			s = val
		default:
			continue
		}
		switch v.Name {
		case oidSysDescr:
			id.Descr = s
		case oidSysObjectID:
			id.ObjectID = strings.TrimPrefix(s, ".")
		case oidSysName:
			id.Name = s
		}
	}
	if id.Descr == "" && id.ObjectID == "" && id.Name == "" {
		return nil, errors.New("no system group")
	}
	return id, nil
}
