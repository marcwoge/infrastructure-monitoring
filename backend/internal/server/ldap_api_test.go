// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

// Integration test against a real OpenLDAP server; skipped unless
// IRONWATCH_TEST_LDAP_URL is set; scripts/ci/ldap-test-server.sh starts a
// suitable server and prints the variables:
//
//	IRONWATCH_TEST_LDAP_URL       ldap://ldap.example.org:389 (StartTLS-capable)
//	IRONWATCH_TEST_LDAP_CA        path of the server's CA certificate (PEM)
//	IRONWATCH_TEST_LDAP_PASSWORD  password of cn=admin,dc=example,dc=org
//
// The directory must contain the entries of testdata/ldap-seed.ldif.

import (
	"os"
	"strings"
	"testing"
	"time"

	"ironwatch/internal/auth"
)

const ldapUserPW = "directory-pw-123"

func ldapTestEnv(t *testing.T) (url, ca, pw string) {
	url = os.Getenv("IRONWATCH_TEST_LDAP_URL")
	if url == "" {
		t.Skip("IRONWATCH_TEST_LDAP_URL not set")
	}
	raw, err := os.ReadFile(os.Getenv("IRONWATCH_TEST_LDAP_CA"))
	if err != nil {
		t.Fatal(err)
	}
	return url, string(raw), os.Getenv("IRONWATCH_TEST_LDAP_PASSWORD")
}

func TestLDAP(t *testing.T) {
	url, ca, adminPW := ldapTestEnv(t)
	e := newEnv(t)
	a := e.adminClient()
	a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "acme", "name": "Acme"}, 201)

	base := map[string]any{
		"enabled": true, "url": url, "startTls": true, "caCert": ca,
		"bindDn": "cn=admin,dc=example,dc=org", "baseDn": "ou=people,dc=example,dc=org",
		"userFilter": "(&(objectClass=inetOrgPerson)(uid={username}))", "usernameAttr": "uid", "nameAttr": "displayName", "groupAttr": "memberOf",
		"mappings": []map[string]any{{"group": "iw-admins", "role": "admin"}, {"group": "cn=iw-viewers,ou=groups,dc=example,dc=org", "role": "viewer", "tenants": []string{"acme"}}},
	}
	with := func(kv ...any) map[string]any {
		m := map[string]any{}
		for k, v := range base {
			m[k] = v
		}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	}

	// validation
	for field, body := range map[string]map[string]any{
		"url":        with("url", "http://ldap.example.org"),
		"startTls":   with("url", "ldaps://ldap.example.org"),
		"userFilter": with("userFilter", "(uid=fixed)"),
		"baseDn":     with("baseDn", "not a dn"),
		"caCert":     with("caCert", "garbage"),
		"mappings":   with("mappings", []map[string]any{}),
	} {
		if r := a.call("PUT", "/api/v1/settings/ldap", body); r.body["field"] != field {
			t.Fatalf("%s: %s", field, r.raw)
		}
	}
	if r := a.call("PUT", "/api/v1/settings/ldap", with("userFilter", "(uid={username}")); r.body["field"] != "userFilter" {
		t.Fatalf("broken filter: %s", r.raw)
	}

	// test button: wrong service password, then the right one
	if r := a.call("POST", "/api/v1/settings/ldap/test", with("bindPassword", "wrong")); r.body["error"] != "ldap_connect" {
		t.Fatalf("%s", r.raw)
	}
	if r := a.call("POST", "/api/v1/settings/ldap/test", with("bindPassword", adminPW, "caCert", "")); r.body["error"] != "ldap_connect" {
		t.Fatalf("unknown CA must fail: %s", r.raw)
	}
	r := a.expect("POST", "/api/v1/settings/ldap/test", with("bindPassword", adminPW, "testUsername", "alice"), 200)
	if r.body["connected"] != true || r.body["access"] != true || r.body["role"] != "admin" {
		t.Fatalf("test: %s", r.raw)
	}
	if u := r.body["user"].(map[string]any); u["dn"] != "uid=alice,ou=people,dc=example,dc=org" || len(u["groups"].([]any)) != 1 {
		t.Fatalf("test user: %s", r.raw)
	}
	if r := a.call("POST", "/api/v1/settings/ldap/test", with("bindPassword", adminPW, "testUsername", "alice", "testPassword", "wrong")); r.body["error"] != "ldap_user" {
		t.Fatalf("%s", r.raw)
	}

	// save (password encrypted, never returned)
	r = a.expect("PUT", "/api/v1/settings/ldap", with("bindPassword", adminPW), 200)
	if r.body["passwordSet"] != true || strings.Contains(string(r.raw), adminPW) || strings.Contains(string(r.raw), "passwordSealed") {
		t.Fatalf("%s", r.raw)
	}
	a.expect("PUT", "/api/v1/settings/ldap", base, 200) // keeps the password

	// sign-in through the normal form
	c := e.client()
	if r := c.login("alice", "wrong"); r.status != 401 {
		t.Fatalf("%s", r.raw)
	}
	if r := c.login("alice", ""); r.status != 401 {
		t.Fatalf("empty password: %s", r.raw)
	}
	if r := c.login("*", ldapUserPW); r.status != 401 {
		t.Fatalf("filter injection: %s", r.raw)
	}
	me := c.expect("POST", "/api/v1/auth/login", map[string]string{"username": "Alice", "password": ldapUserPW}, 200)
	if me.body["source"] != "ldap" || me.body["role"] != "admin" || me.body["displayName"] != "Alice Directory" {
		t.Fatalf("%s", me.raw)
	}
	aliceID := me.body["id"].(float64)
	b := e.client()
	me = b.expect("POST", "/api/v1/auth/login", map[string]string{"username": "bob", "password": ldapUserPW}, 200)
	if ts, _ := me.body["tenants"].([]any); me.body["role"] != "viewer" || len(ts) != 1 || ts[0] != "acme" {
		t.Fatalf("bob: %s", me.raw)
	}
	if r := e.client().login("carol", ldapUserPW); r.status != 401 {
		t.Fatalf("carol has no group: %s", r.raw)
	}
	// the local admin is not affected
	e.client().expect("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": "admin-new-password"}, 200)

	// directory accounts: password is changed in the directory, but 2FA works with the directory password
	c.expect("POST", "/api/v1/auth/password", map[string]string{"currentPassword": ldapUserPW, "newPassword": "something-else-1"}, 409)
	a.expect("POST", "/api/v1/users/"+itoa(int64(aliceID))+"/reset-password", nil, 409)
	if r := c.call("POST", "/api/v1/auth/totp/setup", map[string]string{"currentPassword": "wrong"}); r.body["field"] != "currentPassword" {
		t.Fatalf("%s", r.raw)
	}
	secret, _ := setupTOTP(t, c, ldapUserPW, time.Now())
	m := e.client()
	if r := m.expect("POST", "/api/v1/auth/login", map[string]string{"username": "alice", "password": ldapUserPW}, 200); r.body["mfaRequired"] != true {
		t.Fatalf("2FA for directory user: %s", r.raw)
	}
	e.srv.clockOffset.Store(int64(30 * time.Second))
	m.expect("POST", "/api/v1/auth/login/mfa", map[string]string{"code": auth.TOTPCode(secret, time.Now().Add(30*time.Second))}, 200)

	// groups from a group search instead of memberOf; ldaps instead of StartTLS
	ldaps := strings.Replace(strings.Replace(url, "ldap://", "ldaps://", 1), ":389", ":636", 1)
	// another server address: the stored bind password is not sent there unless entered again
	for _, c := range []struct{ method, path string }{{"PUT", "/api/v1/settings/ldap"}, {"POST", "/api/v1/settings/ldap/test"}} {
		if r := a.call(c.method, c.path, with("startTls", false, "url", ldaps)); r.status != 400 || r.body["error"] != "secret_required" || r.body["field"] != "bindPassword" {
			t.Fatalf("%s: %d %s", c.path, r.status, r.raw)
		}
	}
	a.expect("PUT", "/api/v1/settings/ldap", with("groupAttr", "", "groupFilter", "(&(objectClass=groupOfUniqueNames)(uniqueMember={dn}))",
		"groupBaseDn", "ou=groups,dc=example,dc=org", "startTls", false, "url", ldaps, "bindPassword", adminPW), 200)
	if r := e.client().expect("POST", "/api/v1/auth/login", map[string]string{"username": "bob", "password": ldapUserPW}, 200); r.body["role"] != "viewer" {
		t.Fatalf("group search: %s", r.raw)
	}

	// disabled in Ironwatch, or directory sign-in switched off
	a.expect("PATCH", "/api/v1/users/"+itoa(int64(aliceID)), map[string]any{"disabled": true}, 200)
	if r := e.client().login("alice", ldapUserPW); r.status != 401 {
		t.Fatalf("disabled: %s", r.raw)
	}
	// with("enabled", false) goes back to the first server address, so the bind password is entered again
	a.expect("PUT", "/api/v1/settings/ldap", with("enabled", false, "bindPassword", adminPW), 200)
	if r := e.client().login("bob", ldapUserPW); r.status != 401 {
		t.Fatalf("switched off: %s", r.raw)
	}

	audit := a.expect("GET", "/api/v1/audit", nil, 200)
	for _, action := range []string{"settings.ldap_updated", "settings.ldap_tested", "auth.ldap_failed", "user.created"} {
		if !containsAction(audit.body, action) {
			t.Fatalf("audit %s missing", action)
		}
	}
}

func TestGroupMatches(t *testing.T) {
	for _, c := range []struct {
		mapping, group string
		want           bool
	}{
		{"IW-Admins", "CN=iw-admins,OU=Groups,DC=corp,DC=local", true},
		{"cn=iw-admins,ou=groups,dc=corp,dc=local", "CN=iw-admins,OU=Groups,DC=corp,DC=local", true},
		{"admins", "CN=iw-admins,OU=Groups,DC=corp", false},
		{"b3f1-guid", "B3F1-GUID", true},
		{"groups", "OU=groups,DC=corp", false},
	} {
		if got := groupMatches(c.mapping, c.group); got != c.want {
			t.Errorf("%q vs %q: %v", c.mapping, c.group, got)
		}
	}
}
