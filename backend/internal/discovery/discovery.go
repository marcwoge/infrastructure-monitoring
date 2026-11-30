// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

// Package discovery finds devices in the networks of site collectors: the runner on a collector sweeps the
// configured subnets (ICMP echo, TCP connect on a few ports, the kernel's ARP table), asks the hosts it found for
// their SNMP identity and reverse DNS name and reports them; the core adds the vendor of the MAC address, guesses
// the device type and the matching extension package and keeps the list per tenant and collector.
//
// Everything is implemented here in Go; no external scanner is embedded or called.
package discovery

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Limits of a site's configuration.
const (
	// MinPrefixBits: a range is at most a /22 (1024 addresses).
	MinPrefixBits = 22
	MaxSubnets    = 16
	MaxExcludes   = 64
	MaxPorts      = 32
	MaxCredential = 8
	// MaxDevices limits one report (16 ranges of 1024 addresses).
	MaxDevices = MaxSubnets << (32 - MinPrefixBits)

	DefaultRate          = 100 // probes per second
	MaxRate              = 2000
	DefaultIntervalHours = 24
	MaxIntervalHours     = 30 * 24

	// MaxRunDuration ends a run on the collector; a configuration whose estimate exceeds MaxPlannedDuration is
	// refused (the rest is the margin for answers, reverse DNS and SNMP).
	MaxRunDuration     = 3 * time.Hour
	MaxPlannedDuration = 2 * time.Hour
)

// DefaultPorts are probed when a site does not list its own: remote access, web interfaces and the
// management ports of common infrastructure (each one used by the classification).
var DefaultPorts = []int{22, 23, 80, 443, 445, 502, 631, 3389, 3493, 8006, 8007, 8080, 8443, 9100, 9419, 49000}

// privateV4 are the ranges a site may scan: private networks (RFC 1918). Public ranges are refused, so a collector
// cannot be turned into a scanner of other people's networks; so is the shared address space 100.64.0.0/10
// (RFC 6598), used by carrier-grade NAT and overlay VPNs, where the addresses belong to others.
var privateV4 = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
}

// SNMPCredential is one set of SNMP read credentials tried on every host found.
type SNMPCredential struct {
	Version      string `json:"version"` // 1, 2c or 3
	Community    string `json:"community,omitempty"`
	User         string `json:"user,omitempty"`
	AuthProtocol string `json:"authProtocol,omitempty"`
	AuthPassword string `json:"authPassword,omitempty"`
	PrivProtocol string `json:"privProtocol,omitempty"`
	PrivPassword string `json:"privPassword,omitempty"`
	Context      string `json:"context,omitempty"`
}

// Job is one discovery run handed to a collector.
type Job struct {
	Site    int64            `json:"site"`
	Subnets []string         `json:"subnets"`
	Exclude []string         `json:"exclude"`
	Ports   []int            `json:"ports"`
	Rate    int              `json:"rate"` // probes per second
	SNMP    []SNMPCredential `json:"snmp"`
}

// SNMPIdentity is what a host reports in the system group (MIB-II).
type SNMPIdentity struct {
	Name     string `json:"name,omitempty"`     // sysName
	Descr    string `json:"descr,omitempty"`    // sysDescr
	ObjectID string `json:"objectId,omitempty"` // sysObjectID
}

// Found is one responding host.
type Found struct {
	IP       string        `json:"ip"`
	MAC      string        `json:"mac,omitempty"`
	Hostname string        `json:"hostname,omitempty"` // reverse DNS
	Ports    []int         `json:"ports,omitempty"`    // open TCP ports of the probed list
	SNMP     *SNMPIdentity `json:"snmp,omitempty"`
}

// Report is the result of a run, sent by the collector.
type Report struct {
	Site     int64     `json:"site"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished"`
	Error    string    `json:"error,omitempty"`
	Scanned  int       `json:"scanned"` // addresses probed
	Devices  []Found   `json:"devices"`
}

// ParseSubnet accepts a scannable IPv4 range: private, at most a /22.
func ParseSubnet(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	p, err := netip.ParsePrefix(s)
	if err != nil {
		a, aerr := netip.ParseAddr(s)
		if aerr != nil {
			return netip.Prefix{}, fmt.Errorf("%q is not a CIDR range (e.g. 192.168.10.0/24)", s)
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	p = p.Masked()
	if !p.Addr().Is4() {
		return netip.Prefix{}, fmt.Errorf("%s: only IPv4 ranges can be scanned", s)
	}
	if p.Bits() < MinPrefixBits {
		return netip.Prefix{}, fmt.Errorf("%s is too large: at most /%d (%d addresses) per range", s, MinPrefixBits, 1<<(32-MinPrefixBits))
	}
	for _, r := range privateV4 {
		if r.Contains(p.Addr()) && r.Bits() <= p.Bits() {
			return p, nil
		}
	}
	return netip.Prefix{}, fmt.Errorf("%s is not a private network (10/8, 172.16/12, 192.168/16)", s)
}

// ParseExclude accepts an IPv4 address or range to leave out.
func ParseExclude(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
		return netip.PrefixFrom(a, 32), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil || !p.Addr().Is4() {
		return netip.Prefix{}, fmt.Errorf("%q is not an IPv4 address or range", s)
	}
	return p.Masked(), nil
}

// Config is the part of a site's settings that decides what is scanned.
type Config struct {
	Subnets []string
	Exclude []string
	Ports   []int
	Rate    int
}

// Normalize checks and cleans a configuration; the error names the field ("subnets", "exclude", "ports", "rate").
func (c *Config) Normalize() (field string, err error) {
	if len(c.Subnets) > MaxSubnets {
		return "subnets", fmt.Errorf("at most %d ranges", MaxSubnets)
	}
	subnets := []string{}
	for _, s := range c.Subnets {
		if strings.TrimSpace(s) == "" {
			continue
		}
		p, err := ParseSubnet(s)
		if err != nil {
			return "subnets", err
		}
		if !slices.Contains(subnets, p.String()) {
			subnets = append(subnets, p.String())
		}
	}
	if len(c.Exclude) > MaxExcludes {
		return "exclude", fmt.Errorf("at most %d entries", MaxExcludes)
	}
	exclude := []string{}
	for _, s := range c.Exclude {
		if strings.TrimSpace(s) == "" {
			continue
		}
		p, err := ParseExclude(s)
		if err != nil {
			return "exclude", err
		}
		v := p.String()
		if p.Bits() == 32 {
			v = p.Addr().String()
		}
		if !slices.Contains(exclude, v) {
			exclude = append(exclude, v)
		}
	}
	if len(c.Ports) == 0 {
		c.Ports = slices.Clone(DefaultPorts)
	}
	if len(c.Ports) > MaxPorts {
		return "ports", fmt.Errorf("at most %d ports", MaxPorts)
	}
	ports := []int{}
	for _, p := range c.Ports {
		if p < 1 || p > 65535 {
			return "ports", fmt.Errorf("invalid port %d", p)
		}
		if !slices.Contains(ports, p) {
			ports = append(ports, p)
		}
	}
	slices.Sort(ports)
	if c.Rate == 0 {
		c.Rate = DefaultRate
	}
	if c.Rate < 1 || c.Rate > MaxRate {
		return "rate", fmt.Errorf("between 1 and %d probes per second", MaxRate)
	}
	c.Subnets, c.Exclude, c.Ports = subnets, exclude, ports
	if d := Estimate(len(NewScope(subnets, exclude).Targets()), len(ports), c.Rate); d > MaxPlannedDuration {
		return "rate", fmt.Errorf("a run would take about %s (addresses × ports ÷ rate), at most %s: raise the rate, or use fewer ranges or ports",
			d.Round(time.Minute), MaxPlannedDuration)
	}
	return "", nil
}

// Estimate is the time the probes of a run take at the given rate: one echo request and one connection attempt
// per port for each address.
func Estimate(targets, ports, rate int) time.Duration {
	if rate < 1 {
		rate = DefaultRate
	}
	return time.Duration(targets*(ports+1)) * time.Second / time.Duration(rate)
}

// Scope decides which addresses belong to a site: inside one of its subnets and not excluded.
type Scope struct {
	subnets, exclude []netip.Prefix
}

// NewScope builds the scope of a site; invalid entries are left out (the configuration is checked on saving).
func NewScope(subnets, exclude []string) Scope {
	var s Scope
	for _, v := range subnets {
		if p, err := ParseSubnet(v); err == nil {
			s.subnets = append(s.subnets, p)
		}
	}
	for _, v := range exclude {
		if p, err := ParseExclude(v); err == nil {
			s.exclude = append(s.exclude, p)
		}
	}
	return s
}

// Contains reports whether ip is to be scanned.
func (s Scope) Contains(ip netip.Addr) bool {
	ip = ip.Unmap()
	in := false
	for _, p := range s.subnets {
		if p.Contains(ip) {
			in = true
			break
		}
	}
	if !in {
		return false
	}
	for _, p := range s.exclude {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// Targets lists the addresses to probe: the hosts of every subnet (without network and broadcast address for
// ranges larger than /31) that are not excluded, each once.
func (s Scope) Targets() []netip.Addr {
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	for _, p := range s.subnets {
		first, last := p.Addr(), lastAddr(p)
		if p.Bits() < 31 {
			first, last = first.Next(), last.Prev()
		}
		for a := first; a.IsValid() && a.Compare(last) <= 0; a = a.Next() {
			if !seen[a] && s.Contains(a) {
				seen[a] = true
				out = append(out, a)
			}
		}
	}
	return out
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().As4()
	host := uint32(1)<<(32-p.Bits()) - 1
	v := (uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])) | host
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}
