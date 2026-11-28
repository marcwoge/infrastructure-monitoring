// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"slices"
	"testing"
)

type groupSecurity struct {
	fakeSecurity
	groups []string
}

func (g *groupSecurity) EnsureGroups(_ context.Context, groups []string) error {
	g.groups = append(g.groups, groups...)
	return nil
}

func TestWazuhEnrollment(t *testing.T) {
	e := newEnv(t)
	sec := &groupSecurity{}
	e.srv.opt.Security = sec
	e.srv.opt.WazuhEnrollmentPassword = "enroll-secret"
	a := e.adminClient()
	tr := a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "acme-eu", "name": "Acme"}, 201)
	tok := a.expect("POST", "/api/v1/agent-tokens", map[string]any{"tenantId": tr.body["id"], "name": "servers"}, 201).body["token"].(string)

	group := func(token string) (int, string) {
		req, _ := http.NewRequest("GET", e.ts.URL+"/agent/wazuh", nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
	// the installers learn the group of the token's tenant; Ironwatch creates it in Wazuh first
	if code, body := group(tok); code != 200 || !bytes.Contains([]byte(body), []byte(`"group":"ironwatch-acme-eu"`)) {
		t.Fatalf("%d %s", code, body)
	}
	if !slices.Equal(sec.groups, []string{"ironwatch-acme-eu"}) {
		t.Errorf("groups created: %v", sec.groups)
	}
	for _, bad := range []string{"", "iw_" + "00", "central-secret"} {
		if code, _ := group(bad); code != 401 {
			t.Errorf("token %q: %d", bad, code)
		}
	}
	// security module switched off: no group
	a.expect("PUT", "/api/v1/settings/integrations", map[string]any{"wazuh": map[string]any{"enabled": false}}, 200)
	if code, _ := group(tok); code != 404 {
		t.Errorf("switched off: %d", code)
	}

	// the password: admins only, every reveal audited, never written to the audit log
	r := a.expect("GET", "/api/v1/settings/integrations", nil, 200)
	if r.body["wazuhEnrollmentPasswordKnown"] != true {
		t.Errorf("%s", r.raw)
	}
	if pw := a.expect("POST", "/api/v1/settings/integrations/wazuh/enrollment-password", nil, 200).body["password"]; pw != "enroll-secret" {
		t.Fatalf("password %v", pw)
	}
	al := a.expect("GET", "/api/v1/audit", nil, 200)
	if !bytes.Contains(al.raw, []byte(`"settings.wazuh_enrollment_password_revealed"`)) || bytes.Contains(al.raw, []byte("enroll-secret")) {
		t.Errorf("audit: %s", al.raw)
	}
	ur := a.expect("POST", "/api/v1/users", map[string]any{"username": "op", "role": "operator"}, 201)
	c := e.client()
	tmp := ur.body["temporaryPassword"].(string)
	c.expect("POST", "/api/v1/auth/login", map[string]string{"username": "op", "password": tmp}, 200)
	c.expect("POST", "/api/v1/auth/password", map[string]string{"currentPassword": tmp, "newPassword": "operator-password"}, 200)
	c.expect("POST", "/api/v1/settings/integrations/wazuh/enrollment-password", nil, 403)
	// the public installers never contain it
	for _, f := range []string{"linux.sh", "windows.ps1"} {
		res, err := http.Get(e.ts.URL + "/install/" + f)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != 200 || bytes.Contains(b, []byte("enroll-secret")) {
			t.Errorf("%s: %d, password embedded: %v", f, res.StatusCode, bytes.Contains(b, []byte("enroll-secret")))
		}
	}

	e.srv.opt.WazuhEnrollmentPassword = ""
	a.expect("POST", "/api/v1/settings/integrations/wazuh/enrollment-password", nil, 404)
}
