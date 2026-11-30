// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package discovery

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// ConnState is the outcome of a TCP connection attempt.
type ConnState int

const (
	ConnSilent  ConnState = iota // no answer (filtered, or nobody there)
	ConnOpen                     // accepted
	ConnRefused                  // reset: the host is there, the port closed
)

// Network is what a scan needs from the network (faked in tests).
type Network interface {
	// Ping sends one ICMP echo request to each address, calling wait before each, and returns the addresses that
	// replied. An error means ICMP is not available (e.g. no raw socket permission); the scan goes on without.
	Ping(ctx context.Context, targets []netip.Addr, wait func(context.Context) error) (map[netip.Addr]bool, error)
	Connect(ctx context.Context, ip netip.Addr, port int, timeout time.Duration) ConnState
	// Neighbors returns the kernel's ARP table (complete entries: address → MAC).
	Neighbors() (map[netip.Addr]string, error)
	LookupAddr(ctx context.Context, ip netip.Addr) string
	SNMP(ctx context.Context, ip netip.Addr, cred SNMPCredential, timeout time.Duration) (*SNMPIdentity, error)
}

// Scanner runs discovery jobs.
type Scanner struct {
	Net Network
	Log *slog.Logger
	// timeouts (defaults below; shorter in tests)
	ConnectTimeout, SNMPTimeout, LookupTimeout time.Duration
	// Parallel limits the probes in flight.
	Parallel int
}

func (s *Scanner) defaults() {
	if s.ConnectTimeout == 0 {
		s.ConnectTimeout = 1500 * time.Millisecond
	}
	if s.SNMPTimeout == 0 {
		s.SNMPTimeout = 2 * time.Second
	}
	if s.LookupTimeout == 0 {
		s.LookupTimeout = 2 * time.Second
	}
	if s.Parallel == 0 {
		s.Parallel = 128
	}
	if s.Log == nil {
		s.Log = slog.New(slog.DiscardHandler)
	}
}

// limiter allows rate events per second.
type limiter struct {
	mu   sync.Mutex
	next time.Time
	gap  time.Duration
}

func newLimiter(rate int) *limiter {
	if rate < 1 {
		rate = DefaultRate
	}
	return &limiter{gap: time.Second / time.Duration(rate)}
}

func (l *limiter) wait(ctx context.Context) error {
	l.mu.Lock()
	now := time.Now()
	if l.next.Before(now) {
		l.next = now
	}
	at := l.next
	l.next = l.next.Add(l.gap)
	l.mu.Unlock()
	if d := time.Until(at); d > 0 {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
	return ctx.Err()
}

type hostState struct {
	alive   bool
	refused bool // a port answered with a reset

	mac      string
	ports    []int
	hostname string
	snmp     *SNMPIdentity
}

// rejectingShare: when at least this share of a range's addresses (and minRejecting of them) answer only with
// resets, something in between (a firewall rejecting for the range) answers for them, and resets prove nothing there.
const (
	rejectingShare = 0.5
	minRejecting   = 8
)

// acceptResets counts hosts that only answered with a reset as found, except in ranges where so many addresses
// did that a firewall must have answered for them. Hosts in the ARP table, with an echo reply or an open port
// count anyway.
func (s *Scanner) acceptResets(scope Scope, hosts map[netip.Addr]*hostState) {
	for _, p := range scope.subnets {
		resetOnly := 0
		for a, h := range hosts {
			if p.Contains(a) && h.refused && !h.alive {
				resetOnly++
			}
		}
		total := len(Scope{subnets: []netip.Prefix{p}, exclude: scope.exclude}.Targets())
		if resetOnly >= minRejecting && float64(resetOnly) >= rejectingShare*float64(total) {
			s.Log.Warn("discovery: most addresses of the range answer with a reset – probably a rejecting firewall; "+
				"counting only hosts with an echo reply, an open port or an ARP entry", "range", p.String(), "resets", resetOnly, "addresses", total)
			continue
		}
		for a, h := range hosts {
			if p.Contains(a) && h.refused {
				h.alive = true
			}
		}
	}
}

// Run scans the job's ranges and returns the report (Error set when the run was cut short).
func (s *Scanner) Run(ctx context.Context, job Job) Report {
	s.defaults()
	rep := Report{Site: job.Site, Started: time.Now().UTC(), Devices: []Found{}}
	scope := NewScope(job.Subnets, job.Exclude)
	targets := scope.Targets()
	rep.Scanned = len(targets)
	lim := newLimiter(job.Rate)
	var mu sync.Mutex
	hosts := map[netip.Addr]*hostState{}
	get := func(a netip.Addr) *hostState {
		h := hosts[a]
		if h == nil {
			h = &hostState{}
			hosts[a] = h
		}
		return h
	}

	// 1. ICMP echo
	if replied, err := s.Net.Ping(ctx, targets, lim.wait); err != nil {
		s.Log.Info("discovery: ICMP not available, continuing with TCP and ARP", "err", err)
	} else {
		for a := range replied {
			if scope.Contains(a) {
				get(a).alive = true
			}
		}
	}

	// 2. TCP connect on the port list: an open port shows a host; a reset usually does too, but a firewall that
	// rejects for a routed range answers for every address (see step 3)
	sem := make(chan struct{}, s.Parallel)
	var wg sync.WaitGroup
probe:
	for _, a := range targets {
		for _, port := range job.Ports {
			if lim.wait(ctx) != nil {
				break probe
			}
			sem <- struct{}{}
			wg.Add(1)
			go func() {
				defer func() { <-sem; wg.Done() }()
				switch s.Net.Connect(ctx, a, port, s.ConnectTimeout) {
				case ConnOpen:
					mu.Lock()
					h := get(a)
					h.alive = true
					h.ports = append(h.ports, port)
					mu.Unlock()
				case ConnRefused:
					mu.Lock()
					get(a).refused = true
					mu.Unlock()
				}
			}()
		}
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		rep.Error = "cancelled: " + err.Error()
	}

	// 3. ARP: every address the probes reached in a directly attached network got resolved, including hosts whose
	// firewall drops everything
	if neigh, err := s.Net.Neighbors(); err != nil {
		s.Log.Info("discovery: ARP table not readable", "err", err)
	} else {
		for a, mac := range neigh {
			if mac = NormalizeMAC(mac); mac != "" && scope.Contains(a) {
				h := get(a)
				h.alive, h.mac = true, mac
			}
		}
	}
	s.acceptResets(scope, hosts)

	// 4. name and SNMP identity of each host
	var alive []netip.Addr
	for a, h := range hosts {
		if h.alive {
			alive = append(alive, a)
		}
	}
	slices.SortFunc(alive, func(x, y netip.Addr) int { return x.Compare(y) })
	for _, a := range alive {
		if ctx.Err() != nil {
			break
		}
		h := hosts[a]
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-sem; wg.Done() }()
			lctx, cancel := context.WithTimeout(ctx, s.LookupTimeout)
			name := s.Net.LookupAddr(lctx, a)
			cancel()
			var id *SNMPIdentity
			for _, c := range job.SNMP {
				if lim.wait(ctx) != nil {
					break
				}
				if v, err := s.Net.SNMP(ctx, a, c, s.SNMPTimeout); err == nil && v != nil {
					id = v
					break
				}
			}
			mu.Lock()
			h.hostname, h.snmp = name, id
			mu.Unlock()
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil && rep.Error == "" {
		rep.Error = "cancelled: " + err.Error()
	}

	for _, a := range alive {
		h := hosts[a]
		slices.Sort(h.ports)
		rep.Devices = append(rep.Devices, Found{IP: a.String(), MAC: h.mac, Hostname: h.hostname, Ports: h.ports, SNMP: h.snmp})
	}
	rep.Finished = time.Now().UTC()
	return rep
}
