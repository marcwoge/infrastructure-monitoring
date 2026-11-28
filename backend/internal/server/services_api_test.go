// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"bytes"
	"testing"
)

func TestServicesAPI(t *testing.T) {
	e := newEnv(t)
	a := e.adminClient()
	a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "acme", "name": "Acme"}, 201)
	a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "other", "name": "Other"}, 201)

	r := a.expect("GET", "/api/v1/services", nil, 200)
	// failed first; the Windows service set to auto that is stopped is a problem, the manual one is not
	if !bytes.Contains(r.raw, []byte(`"summary":{"running":1,"starting":0,"failed":3,"inactive":2,"ignored":0}`)) ||
		!bytes.Contains(r.raw, []byte(`"name":"w3svc","displayName":"World Wide Web Publishing Service","state":"failed"`)) {
		t.Fatalf("%s", r.raw)
	}

	// ignoring: shown as ignored, no longer counted as failed
	a.expect("PUT", "/api/v1/services/ignore", map[string]any{"tenant": "acme", "host": "WEB1", "service": "networking.service", "ignored": true}, 204)
	r = a.expect("GET", "/api/v1/services", nil, 200)
	if !bytes.Contains(r.raw, []byte(`"failed":2,"inactive":2,"ignored":1`)) || !bytes.Contains(r.raw, []byte(`"name":"networking.service","state":"failed","raw":"failed","ignored":true`)) {
		t.Fatalf("%s", r.raw)
	}
	if r := a.call("PUT", "/api/v1/services/ignore", map[string]any{"tenant": "acme", "host": "a b", "service": "x", "ignored": true}); r.status != 422 || r.body["field"] != "host" {
		t.Fatalf("%d %s", r.status, r.raw)
	}

	// a viewer of acme sees only acme and may not ignore
	ur := a.expect("POST", "/api/v1/users", map[string]any{"username": "cust", "role": "viewer", "tenants": []string{"acme"}}, 201)
	c := e.client()
	tmp := ur.body["temporaryPassword"].(string)
	c.expect("POST", "/api/v1/auth/login", map[string]string{"username": "cust", "password": tmp}, 200)
	c.expect("POST", "/api/v1/auth/password", map[string]string{"currentPassword": tmp, "newPassword": "customer-password"}, 200)
	e.data.seen()
	r = c.expect("GET", "/api/v1/services", nil, 200)
	if bytes.Contains(r.raw, []byte(`postgresql.service`)) {
		t.Fatalf("foreign tenant visible: %s", r.raw)
	}
	if f := e.data.seen(); len(f) == 0 || f[0] != `{tenant=~"^(acme)$"}` {
		t.Fatalf("filter %q", f)
	}
	c.expect("PUT", "/api/v1/services/ignore", map[string]any{"tenant": "acme", "host": "web1", "service": "nginx.service", "ignored": true}, 403)

	a.expect("PUT", "/api/v1/services/ignore", map[string]any{"tenant": "acme", "host": "web1", "service": "networking.service", "ignored": false}, 204)
	if r := a.expect("GET", "/api/v1/services", nil, 200); !bytes.Contains(r.raw, []byte(`"failed":3`)) {
		t.Fatalf("%s", r.raw)
	}
}
