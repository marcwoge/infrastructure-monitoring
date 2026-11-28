// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package netguard

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func testGuard(t *testing.T) *Guard {
	t.Helper()
	stack, err := ParseSubnets(DefaultStackSubnet)
	if err != nil {
		t.Fatal(err)
	}
	return New(stack...)
}

func TestCheck(t *testing.T) {
	g := testGuard(t)
	g.SetStackAddrs([]netip.Addr{netip.MustParseAddr("172.30.5.9")})
	blocked := []string{
		"127.0.0.1", "127.1.2.3", "::1", "0.0.0.0", "0.1.2.3", "::",
		"169.254.169.254", "169.254.1.1", "fe80::1", "fd00:ec2::254", "100.100.100.200",
		"10.182.0.1", "10.182.0.254", // stack subnet
		"172.30.5.9",             // resolved stack service outside the subnet
		"::ffff:127.0.0.1",       // IPv4-mapped loopback
		"::ffff:169.254.169.254", // IPv4-mapped metadata
		"64:ff9b::7f00:1",        // NAT64 loopback
		"224.0.0.1", "ff02::1", "255.255.255.255",
	}
	for _, a := range blocked {
		if err := g.Check(netip.MustParseAddr(a)); !errors.Is(err, ErrBlocked) {
			t.Errorf("%s: expected blocked, got %v", a, err)
		}
	}
	allowed := []string{
		"10.0.0.5", "10.182.1.1", "192.168.1.10", "172.16.0.1", "172.30.5.10",
		"fd12:3456::1", "8.8.8.8", "2001:db8::1", "100.64.0.1",
	}
	for _, a := range allowed {
		if err := g.Check(netip.MustParseAddr(a)); err != nil {
			t.Errorf("%s: expected allowed, got %v", a, err)
		}
	}
}

func TestAllowedRanges(t *testing.T) {
	g := testGuard(t)
	if err := g.SetAllowed([]string{"10.182.0.50/32", " 127.0.0.0/8 "}); err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{"10.182.0.50", "127.0.0.1"} {
		if err := g.Check(netip.MustParseAddr(a)); err != nil {
			t.Errorf("%s: expected allowed by range, got %v", a, err)
		}
	}
	if err := g.Check(netip.MustParseAddr("10.182.0.51")); err == nil {
		t.Error("10.182.0.51 must stay blocked")
	}
}

func TestValidateAllowed(t *testing.T) {
	got, err := ValidateAllowed([]string{"vsphere-exporter:9752", "Exporter.Local", "10.182.0.7/24", "", "exporter.local", "[::1]:80"})
	if err != nil {
		t.Fatal(err)
	}
	want := "vsphere-exporter:9752,exporter.local,10.182.0.0/24,[::1]:80"
	if strings.Join(got, ",") != want {
		t.Errorf("got %v, want %s", got, want)
	}
	for _, bad := range []string{"http://x", "x:0", "x:99999", "10.0.0.0/33", "a b", "user@host", "a..b"} {
		if _, err := ValidateAllowed([]string{bad}); err == nil {
			t.Errorf("%q: expected error", bad)
		}
	}
}

func get(t *testing.T, g *Guard, url string) error {
	t.Helper()
	c := &http.Client{Transport: g.Transport()}
	resp, err := c.Get(url)
	if err == nil {
		resp.Body.Close()
	}
	return err
}

func TestDialBlocksLoopback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()
	g := testGuard(t)

	if err := get(t, g, srv.URL); !errors.Is(err, ErrBlocked) {
		t.Fatalf("expected blocked, got %v", err)
	}
	// a host name is checked on the address it resolves to when dialling
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err := get(t, g, "http://localhost:"+port); !errors.Is(err, ErrBlocked) {
		t.Fatalf("localhost: expected blocked, got %v", err)
	}
}

func TestDialAllowList(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))

	g := testGuard(t)
	if err := g.SetAllowed([]string{"localhost:" + port}); err != nil {
		t.Fatal(err)
	}
	if err := get(t, g, "http://localhost:"+port); err != nil {
		t.Fatalf("allow-listed host:port: %v", err)
	}
	// only that port of that name
	if err := get(t, g, srv.URL); !errors.Is(err, ErrBlocked) {
		t.Fatalf("127.0.0.1 is not on the list: %v", err)
	}

	if err := g.SetAllowed([]string{"localhost"}); err != nil {
		t.Fatal(err)
	}
	if err := get(t, g, "http://LOCALHOST:"+port); err != nil {
		t.Fatalf("allow-listed host: %v", err)
	}
}

// DNS rebinding: the name resolves to a harmless address while the URL is checked and to
// an internal one when the connection is made. The guard sees only the dialled address.
func TestDialRebinding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))

	g := testGuard(t)
	// a resolver that "rebinds" to 127.0.0.1 at dial time
	tr := g.Transport()
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		_, p, _ := net.SplitHostPort(addr)
		return g.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", p))
	}
	c := &http.Client{Transport: tr}
	_, err := c.Get("http://device.example:" + port)
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("expected blocked, got %v", err)
	}
}

func TestRefreshStack(t *testing.T) {
	g := New()
	g.Resolve = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "victoriametrics" {
			return []netip.Addr{netip.MustParseAddr("192.168.250.3")}, nil
		}
		return nil, errors.New("not found")
	}
	g.RefreshStack(context.Background(), StackServices)
	if err := g.Check(netip.MustParseAddr("192.168.250.3")); !errors.Is(err, ErrBlocked) {
		t.Fatalf("resolved stack service: %v", err)
	}
	if err := g.Check(netip.MustParseAddr("192.168.250.4")); err != nil {
		t.Fatalf("neighbour: %v", err)
	}
}
