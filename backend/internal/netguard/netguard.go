// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

// Package netguard keeps outbound HTTP requests that the core makes on behalf of
// extension packages and notification channels away from the core itself and the
// stack's internal services.
//
// The check runs when the connection is made (net.Dialer.Control), on the address
// actually dialled. A host name that resolves to a public address when it is
// validated and to an internal one when it is used (DNS rebinding) is caught as well.
//
// Always blocked: loopback, unspecified, link-local (including cloud metadata
// services such as 169.254.169.254), multicast and the stack's own Docker network.
// Private device networks (RFC 1918, ULA) stay reachable. Administrators can allow
// exceptions as "host:port", "host" or a CIDR range.
package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ErrBlocked is wrapped by all errors of refused connections.
var ErrBlocked = errors.New("internal address not allowed")

// BlockedError names the refused address.
type BlockedError struct {
	Addr   netip.Addr
	Reason string
}

func (e *BlockedError) Error() string {
	return fmt.Sprintf("%s (%s): %v – an administrator can allow it under Settings → Extensions", e.Addr, e.Reason, ErrBlocked)
}

func (e *BlockedError) Unwrap() error { return ErrBlocked }

// DefaultStackSubnet is the Docker network of the compose stack (IRONWATCH_SUBNET).
const DefaultStackSubnet = "10.182.0.0/24"

// StackServices are the compose service names of the stack. Their current addresses
// are blocked too, in case the stack does not run in IRONWATCH_SUBNET.
var StackServices = []string{
	"core", "gateway", "postgres", "victoriametrics", "victorialogs", "ntfy", "alloy", "collector",
	"vsphere-exporter", "wazuh.manager", "wazuh.indexer", "wazuh.dashboard",
}

var alwaysBlocked = []struct {
	prefix netip.Prefix
	reason string
}{
	{netip.MustParsePrefix("0.0.0.0/8"), "this network"},
	{netip.MustParsePrefix("127.0.0.0/8"), "loopback"},
	{netip.MustParsePrefix("169.254.0.0/16"), "link-local / cloud metadata"},
	{netip.MustParsePrefix("100.100.100.200/32"), "cloud metadata"},
	{netip.MustParsePrefix("224.0.0.0/4"), "multicast"},
	{netip.MustParsePrefix("255.255.255.255/32"), "broadcast"},
	{netip.MustParsePrefix("::/128"), "unspecified"},
	{netip.MustParsePrefix("::1/128"), "loopback"},
	{netip.MustParsePrefix("fe80::/10"), "link-local"},
	{netip.MustParsePrefix("fd00:ec2::254/128"), "cloud metadata"},
	{netip.MustParsePrefix("ff00::/8"), "multicast"},
}

// nat64 embeds IPv4 addresses into IPv6 (RFC 6052); the embedded address is checked as well.
var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// Guard decides which addresses outbound connections may reach.
type Guard struct {
	mu         sync.RWMutex
	stack      []netip.Prefix          // configured stack networks
	stackAddrs map[netip.Addr]struct{} // resolved addresses of the stack services
	allowHosts map[string]struct{}     // "host:port" or "host", lower case
	allowNets  []netip.Prefix

	// Resolve looks up stack service names (net.DefaultResolver; replaced in tests).
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
}

// New creates a guard that blocks the given stack networks in addition to the fixed list.
func New(stack ...netip.Prefix) *Guard {
	return &Guard{
		stack:      stack,
		stackAddrs: map[netip.Addr]struct{}{},
		allowHosts: map[string]struct{}{},
		Resolve: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
	}
}

// ParseSubnets reads a comma-separated list of CIDR ranges (IRONWATCH_SUBNET).
func ParseSubnets(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		p, err := netip.ParsePrefix(part)
		if err != nil {
			return nil, fmt.Errorf("invalid subnet %q", part)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// ValidateAllowed checks an allow-list and returns it normalized. Entries are "host:port",
// "host" (any port) or a CIDR range such as "10.182.0.50/32".
func ValidateAllowed(entries []string) ([]string, error) {
	out := []string{}
	seen := map[string]bool{}
	for _, e := range entries {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" || seen[e] {
			continue
		}
		if strings.Contains(e, "/") {
			p, err := netip.ParsePrefix(e)
			if err != nil {
				return nil, fmt.Errorf("invalid range %q", e)
			}
			e = p.Masked().String()
		} else if !validHostPort(e) {
			return nil, fmt.Errorf("invalid entry %q (host, host:port or CIDR range)", e)
		}
		seen[e] = true
		out = append(out, e)
	}
	return out, nil
}

func validHostPort(e string) bool {
	host := e
	if h, p, err := net.SplitHostPort(e); err == nil {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return false
		}
		host = h
	}
	if host == "" || strings.ContainsAny(host, " /?#@") {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

// SetAllowed replaces the administrator's exceptions (see ValidateAllowed).
func (g *Guard) SetAllowed(entries []string) error {
	norm, err := ValidateAllowed(entries)
	if err != nil {
		return err
	}
	hosts := map[string]struct{}{}
	var nets []netip.Prefix
	for _, e := range norm {
		if p, err := netip.ParsePrefix(e); err == nil {
			nets = append(nets, p)
			continue
		}
		hosts[e] = struct{}{}
	}
	g.mu.Lock()
	g.allowHosts, g.allowNets = hosts, nets
	g.mu.Unlock()
	return nil
}

// SetStackAddrs replaces the resolved addresses of the stack services.
func (g *Guard) SetStackAddrs(addrs []netip.Addr) {
	m := make(map[netip.Addr]struct{}, len(addrs))
	for _, a := range addrs {
		m[a.Unmap()] = struct{}{}
	}
	g.mu.Lock()
	g.stackAddrs = m
	g.mu.Unlock()
}

// RefreshStack resolves the stack service names once (names that do not resolve are skipped).
func (g *Guard) RefreshStack(ctx context.Context, names []string) {
	var addrs []netip.Addr
	for _, n := range names {
		c, cancel := context.WithTimeout(ctx, 2*time.Second)
		a, err := g.Resolve(c, n)
		cancel()
		if err == nil {
			addrs = append(addrs, a...)
		}
	}
	g.SetStackAddrs(addrs)
}

// WatchStack resolves the stack service names now and every interval until ctx ends
// (containers get new addresses when they are recreated).
func (g *Guard) WatchStack(ctx context.Context, names []string, interval time.Duration) {
	g.RefreshStack(ctx, names)
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				g.RefreshStack(ctx, names)
			}
		}
	}()
}

// hostAllowed reports whether addr ("host:port" as passed to Dial) is an administrator exception.
func (g *Guard) hostAllowed(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	_, ok := g.allowHosts[strings.ToLower(addr)]
	if !ok {
		_, ok = g.allowHosts[strings.ToLower(strings.Trim(host, "[]"))]
	}
	return ok
}

// Check returns an error if ip must not be dialled.
func (g *Guard) Check(ip netip.Addr) error {
	ip = ip.Unmap().WithZone("")
	g.mu.RLock()
	defer g.mu.RUnlock()
	for _, p := range g.allowNets {
		if p.Contains(ip) {
			return nil
		}
	}
	candidates := []netip.Addr{ip}
	if nat64.Contains(ip) {
		b := ip.As16()
		candidates = append(candidates, netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}))
	}
	for _, c := range candidates {
		for _, b := range alwaysBlocked {
			if b.prefix.Contains(c) {
				return &BlockedError{Addr: ip, Reason: b.reason}
			}
		}
		for _, p := range g.stack {
			if p.Contains(c) {
				return &BlockedError{Addr: ip, Reason: "Ironwatch stack network"}
			}
		}
		if _, ok := g.stackAddrs[c]; ok {
			return &BlockedError{Addr: ip, Reason: "Ironwatch stack service"}
		}
	}
	return nil
}

// control is the net.Dialer.Control hook: address is the resolved "ip:port".
func (g *Guard) control(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		host, _, _ := net.SplitHostPort(address)
		a, perr := netip.ParseAddr(host)
		if perr != nil {
			return fmt.Errorf("%w: unparsable address %q", ErrBlocked, address)
		}
		return g.Check(a)
	}
	return g.Check(ap.Addr())
}

// DialContext dials like net.Dialer but refuses blocked addresses. Host names on the
// allow-list ("host:port" or "host") are dialled without the check.
func (g *Guard) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	if !g.hostAllowed(addr) {
		d.Control = g.control
	}
	return d.DialContext(ctx, network, addr)
}

// Transport returns a clone of http.DefaultTransport that dials through the guard and
// ignores proxy settings from the environment (a proxy would dial on our behalf).
func (g *Guard) Transport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	t.DialContext = g.DialContext
	return t
}
