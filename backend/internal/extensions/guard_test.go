// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package extensions

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ironwatch/internal/netguard"
	"ironwatch/internal/store"
)

// Requests of packages run by the core go through the network guard: no loopback, link-local
// (cloud metadata) or stack addresses, unless an administrator allowed the target.
func TestPollWithGuard(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"v":1}`)
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))

	stack, _ := netguard.ParseSubnets(netguard.DefaultStackSubnet)
	g := netguard.New(stack...)
	dev := func(url string) *Device {
		return &Device{Class: "service", Collect: Collect{Interval: Duration(60e9), Timeout: Duration(5e9), Requests: []Request{
			{ID: "api", Method: "GET", URL: url, Format: "json", Metrics: []Metric{{Name: "svc_v", Value: "v"}}},
		}}}
	}

	for _, u := range []string{srv.URL, "http://localhost:" + port, "http://{{host}}:" + port} {
		res := PollWith(context.Background(), dev(u), Values{"host": "127.0.0.1"}, g.DialContext)
		if res.Up || !strings.Contains(res.Requests[0].Error, "not allowed") {
			t.Fatalf("%s: expected blocked, got %+v", u, res.Requests)
		}
	}
	// without a guard (site collectors), and with an administrator's exception
	if res := Poll(context.Background(), dev(srv.URL), nil); !res.Up {
		t.Fatalf("unguarded: %+v", res.Requests)
	}
	if err := g.SetAllowed([]string{"localhost:" + port}); err != nil {
		t.Fatal(err)
	}
	if res := PollWith(context.Background(), dev("http://localhost:"+port), nil, g.DialContext); !res.Up {
		t.Fatalf("allowed: %+v", res.Requests)
	}
	if res := PollWith(context.Background(), dev(srv.URL), nil, g.DialContext); res.Up {
		t.Fatal("other names for the same address stay blocked")
	}
}

// The import into VictoriaMetrics carries the generated credentials.
func TestImportAuth(t *testing.T) {
	var user, pw string
	vm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pw, _ = r.BasicAuth()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer vm.Close()
	m := NewManager(nil, nil, nil, vm.URL)
	m.SetImportAuth("ironwatch", "s3cret")
	man := &Manifest{ID: "x", Device: &Device{Class: "service"}}
	if err := m.write(context.Background(), man, store.ExtensionInstance{TenantSlug: "acme", Name: "dev"}, Result{Up: true}); err != nil {
		t.Fatal(err)
	}
	if user != "ironwatch" || pw != "s3cret" {
		t.Fatalf("auth %q %q", user, pw)
	}
}
