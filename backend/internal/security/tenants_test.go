// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package security

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
)

func TestTenantGroup(t *testing.T) {
	if g := TenantGroup("acme-eu"); g != "ironwatch-acme-eu" {
		t.Errorf("group %q", g)
	}
	for _, bad := range []string{"", "Acme", "a/b", "a b", strings.Repeat("a", 64)} {
		if g := TenantGroup(bad); g != "" {
			t.Errorf("%q: group %q", bad, g)
		}
	}
	if groupTenant("ironwatch-acme") != "acme" || groupTenant("default") != "" || groupTenant("ironwatch-") != "" {
		t.Error("groupTenant")
	}
}

func TestBind(t *testing.T) {
	agents := []Agent{
		{ID: "001", Name: "web1", Groups: []string{"default", "ironwatch-acme"}},
		{ID: "002", Name: "web1", Groups: []string{"ironwatch-other"}}, // same name, other tenant
		{ID: "003", Name: "Legacy", Groups: []string{"default"}},       // enrolled before tenant groups
		{ID: "004", Name: "shared"},                                    // legacy, name in two tenants
		{ID: "005", Name: "x", Groups: []string{"ironwatch-acme", "ironwatch-other"}},
		{ID: "006", Name: "web1"}, // legacy agent named like systems of two tenants
	}
	hostTenants := map[string][]string{
		"web1":   {"acme", "other"},
		"legacy": {"acme"},
		"shared": {"acme", "other"},
	}
	b := Bind(agents, hostTenants)
	want := map[string]string{"001": "acme", "002": "other", "003": "acme", "004": "", "005": "", "006": "", "999": ""}
	for id, tenant := range want {
		if got := b.Tenant(id); got != tenant {
			t.Errorf("agent %s: tenant %q, want %q", id, got, tenant)
		}
	}
	acme := func(t string) bool { return t == "acme" }
	if ids := b.IDs(acme, ""); !slices.Equal(ids, []string{"001", "003"}) {
		t.Errorf("acme agents: %v", ids)
	}
	if ids := b.IDs(acme, "WEB1"); !slices.Equal(ids, []string{"001"}) {
		t.Errorf("acme web1: %v", ids)
	}
	if ids := b.IDs(func(string) bool { return false }, ""); ids == nil || len(ids) != 0 {
		t.Errorf("no tenant must give an empty, non-nil list: %#v", ids)
	}
	// removed agents: only a name unique across tenants maps
	if b.TenantOf("998", "legacy") != "acme" || b.TenantOf("998", "web1") != "" || b.TenantOf("002", "legacy") != "other" {
		t.Error("TenantOf")
	}
}

func TestEnsureGroups(t *testing.T) {
	var created []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/security/user/authenticate":
			fmt.Fprint(w, `{"data":{"token":"tok"}}`)
		case r.Header.Get("Authorization") != "Bearer tok":
			w.WriteHeader(http.StatusUnauthorized)
		case r.Method == http.MethodGet && r.URL.Path == "/groups":
			fmt.Fprint(w, `{"data":{"affected_items":[{"name":"default"},{"name":"ironwatch-acme"}]}}`)
		case r.Method == http.MethodPost && r.URL.Path == "/groups":
			var b struct {
				GroupID string `json:"group_id"`
			}
			_ = json.NewDecoder(r.Body).Decode(&b)
			created = append(created, b.GroupID)
			fmt.Fprint(w, `{"error":0}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c, err := New(Config{APIURL: srv.URL, APIUser: "wazuh-wui", APIPassword: "pw", APIInsecureTLS: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.EnsureGroups(context.Background(), []string{"ironwatch-acme", "ironwatch-other"}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(created, []string{"ironwatch-other"}) {
		t.Errorf("created %v", created)
	}
}

func TestSCA(t *testing.T) {
	var asked []string
	var mu sync.Mutex
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/security/user/authenticate":
			fmt.Fprint(w, `{"data":{"token":"tok"}}`)
		case r.Header.Get("Authorization") != "Bearer tok":
			w.WriteHeader(http.StatusUnauthorized)
		case r.URL.Path == "/sca/001":
			mu.Lock()
			asked = append(asked, "001")
			mu.Unlock()
			fmt.Fprint(w, `{"data":{"affected_items":[
				{"policy_id":"cis_debian12","name":"CIS Debian Linux 12 Benchmark","pass":120,"fail":60,"invalid":5,"total_checks":185,"score":66,"end_scan":"2026-11-30T03:00:00Z"},
				{"policy_id":"empty","name":"not evaluated","pass":0,"fail":0,"invalid":3,"total_checks":3,"score":0}]}}`)
		case r.URL.Path == "/sca/002":
			w.WriteHeader(http.StatusBadRequest) // e.g. never connected
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c, err := New(Config{APIURL: srv.URL, APIUser: "wazuh-wui", APIPassword: "pw", APIInsecureTLS: true})
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.SCA(context.Background(), []string{"001", "002", "../x"})
	// failed agents make the result partial: reported, while the others' results are kept
	if err == nil || !strings.Contains(err.Error(), "2 of 3 agents") {
		t.Errorf("error: %v", err)
	}
	if len(res) != 1 || res[0].AgentID != "001" || res[0].Score != 66 || res[0].Fail != 60 || res[0].EndScan.IsZero() {
		t.Fatalf("results: %+v", res)
	}
	if len(asked) != 1 {
		t.Errorf("asked %v", asked)
	}
}
