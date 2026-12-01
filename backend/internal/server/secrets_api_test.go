// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"ironwatch/internal/notify"
	"ironwatch/internal/store"
	"ironwatch/internal/testdb"
	"ironwatch/internal/vault"
)

const testVaultKey = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

// legacySeal produces a value as versions up to 0.1.20 stored it (no AAD).
func legacySeal(t *testing.T, value any) []byte {
	t.Helper()
	key, _ := hex.DecodeString(testVaultKey)
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)
	plain, _ := json.Marshal(value)
	nonce := make([]byte, aead.NonceSize())
	_, _ = rand.Read(nonce)
	return aead.Seal(nonce, nonce, plain, nil)
}

// hookRecorder is a webhook endpoint that records the Authorization header and path.
type hookRecorder struct {
	mu    sync.Mutex
	auth  []string
	paths []string
	srv   *httptest.Server
}

func newHook(t *testing.T) *hookRecorder {
	h := &hookRecorder{}
	h.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		h.auth = append(h.auth, r.Header.Get("Authorization"))
		h.paths = append(h.paths, r.URL.Path)
		h.mu.Unlock()
	}))
	t.Cleanup(h.srv.Close)
	return h
}

func TestChannelRetargeting(t *testing.T) {
	e := newEnv(t)
	a := e.adminClient()
	mail := func(host string, port int, security, password string) map[string]any {
		return map[string]any{"name": "Mail", "type": "email", "enabled": true, "minSeverity": "warning", "locale": "en",
			"config": map[string]any{"host": host, "port": port, "security": security, "username": "mon", "from": "mon@example.com", "to": []string{"ops@example.com"}},
			"secret": map[string]any{"password": password}}
	}
	r := a.expect("POST", "/api/v1/notification-channels", mail("smtp.example.com", 587, "starttls", "smtp-pw"), 201)
	id := itoa(int64(r.body["id"].(float64)))
	// unchanged destination: the stored password is kept
	a.expect("PUT", "/api/v1/notification-channels/"+id, mail("smtp.example.com", 587, "starttls", ""), 200)
	for name, body := range map[string]map[string]any{
		"host":     mail("smtp.attacker.example", 587, "starttls", ""),
		"port":     mail("smtp.example.com", 2525, "starttls", ""),
		"security": mail("smtp.example.com", 587, "none", ""),
	} {
		if r := a.call("PUT", "/api/v1/notification-channels/"+id, body); r.status != 400 || r.body["error"] != "secret_required" || r.body["field"] != "secret.password" {
			t.Fatalf("%s: %d %s", name, r.status, r.raw)
		}
	}
	// entered again: accepted
	a.expect("PUT", "/api/v1/notification-channels/"+id, mail("smtp.attacker.example", 587, "starttls", "smtp-pw"), 200)

	// ntfy: a new server needs the token again, the bundled server never gets it
	ntfy := func(server, token string) map[string]any {
		return map[string]any{"name": "Push", "type": "ntfy", "enabled": true, "minSeverity": "warning", "locale": "en",
			"config": map[string]any{"serverUrl": server, "topic": "alerts"}, "secret": map[string]any{"token": token}}
	}
	r = a.expect("POST", "/api/v1/notification-channels", ntfy("https://ntfy.example.com", "tk_x"), 201)
	nid := itoa(int64(r.body["id"].(float64)))
	if r := a.call("PUT", "/api/v1/notification-channels/"+nid, ntfy("https://ntfy.attacker.example", "")); r.body["field"] != "secret.token" {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	a.expect("PUT", "/api/v1/notification-channels/"+nid, ntfy("", ""), 200)
}

func TestDeviceAndProfileRetargeting(t *testing.T) {
	e := newEnv(t)
	a := e.adminClient()
	tid := a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "acme", "name": "Acme"}, 201).body["id"]
	other := a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "other", "name": "Other"}, 201).body["id"]
	dev := func(address string, secret map[string]string) map[string]any {
		return map[string]any{"tenantId": tid, "name": "sw-core", "address": address, "collector": "", "site": "hq",
			"modules": "system,if_mib", "snmpVersion": "2c", "enabled": true, "secret": secret}
	}
	r := a.expect("POST", "/api/v1/devices", dev("10.0.0.2", map[string]string{"community": "s3cret"}), 200)
	id := itoa(int64(r.body["id"].(float64)))
	a.expect("PUT", "/api/v1/devices/"+id, dev("10.0.0.2", nil), 200)
	if r := a.call("PUT", "/api/v1/devices/"+id, dev("10.0.0.99", nil)); r.status != 400 || r.body["field"] != "secret.community" {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	a.expect("PUT", "/api/v1/devices/"+id, dev("10.0.0.99", map[string]string{"community": "s3cret"}), 200)

	// renaming or deleting a device removes the system it reported under the old name (it would stay "unreachable")
	ctx := context.Background()
	hasHost := func(name string) bool {
		hosts, err := e.st.ListHosts(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range hosts {
			if h.Tenant == "acme" && h.Host == name {
				return true
			}
		}
		return false
	}
	for _, n := range []string{"sw-core", "sw-edge"} {
		if err := e.st.UpsertHost(ctx, store.HostRecord{Tenant: "acme", Host: n, OS: "network", LastSeen: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	renamed := dev("10.0.0.99", nil)
	renamed["name"] = "sw-edge"
	a.expect("PUT", "/api/v1/devices/"+id, renamed, 200)
	if hasHost("sw-core") || !hasHost("sw-edge") {
		t.Fatal("system under the old device name kept, or the new one removed")
	}
	a.expect("DELETE", "/api/v1/devices/"+id, nil, 204)
	if hasHost("sw-edge") {
		t.Fatal("system of a deleted device kept")
	}

	prof := func(tenant any, mod map[string]any) map[string]any {
		return map[string]any{"name": "DB", "tenantId": tenant, "os": "linux", "enabled": true, "modules": []map[string]any{mod}}
	}
	r = a.expect("POST", "/api/v1/agent-profiles", prof(tid, map[string]any{"type": "postgres", "label": "db", "secret": map[string]string{"dsn": "postgres://mon:pw@db/x"}}), 200)
	pid := itoa(int64(r.body["id"].(float64)))
	key := r.body["modules"].([]any)[0].(map[string]any)["key"]
	if r := a.call("PUT", "/api/v1/agent-profiles/"+pid, prof(other, map[string]any{"key": key, "type": "postgres", "label": "db"})); r.status != 400 || r.body["field"] != "modules.0.dsn" {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	a.expect("PUT", "/api/v1/agent-profiles/"+pid, prof(tid, map[string]any{"key": key, "type": "postgres", "label": "db"}), 200)
}

// LDAP without a directory server: the checks happen before any connection.
func TestLDAPRetargeting(t *testing.T) {
	e := newEnv(t)
	a := e.adminClient()
	base := map[string]any{"enabled": false, "url": "ldap://dc.example.com", "startTls": true, "bindDn": "cn=svc,dc=example,dc=com",
		"baseDn": "dc=example,dc=com", "userFilter": "(uid={username})", "mappings": []map[string]any{}}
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
	a.expect("PUT", "/api/v1/settings/ldap", with("bindPassword", "bind-pw"), 200)
	a.expect("PUT", "/api/v1/settings/ldap", with("baseDn", "ou=people,dc=example,dc=com"), 200) // not a destination
	for name, body := range map[string]map[string]any{
		"url":      with("url", "ldap://attacker.example"),
		"startTls": with("startTls", false),
		"caCert":   with("caCert", "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"),
	} {
		for _, c := range []struct{ method, path string }{{"PUT", "/api/v1/settings/ldap"}, {"POST", "/api/v1/settings/ldap/test"}} {
			if r := a.call(c.method, c.path, body); r.status != 400 || r.body["error"] != "secret_required" || r.body["field"] != "bindPassword" {
				t.Fatalf("%s %s: %d %s", name, c.path, r.status, r.raw)
			}
		}
	}
	a.expect("PUT", "/api/v1/settings/ldap", with("url", "ldap://dc2.example.com", "bindPassword", "bind-pw"), 200)
	if r := a.expect("GET", "/api/v1/settings/ldap", nil, 200); r.body["passwordSet"] != true {
		t.Fatalf("%s", r.raw)
	}
}

// A sealed secret copied into another row (database write access) no longer decrypts.
func TestVaultBindsSecretsToRows(t *testing.T) {
	e, dbURL := newEnvWithURL(t)
	a := e.adminClient()
	hook := newHook(t)
	ch := func(name, path, auth string) map[string]any {
		return map[string]any{"name": name, "type": "webhook", "enabled": true, "minSeverity": "warning", "locale": "en",
			"config": map[string]any{}, "secret": map[string]any{"url": hook.srv.URL + path, "authorization": auth}}
	}
	ida := itoa(int64(a.expect("POST", "/api/v1/notification-channels", ch("A", "/a", "Bearer secret-a"), 201).body["id"].(float64)))
	idb := itoa(int64(a.expect("POST", "/api/v1/notification-channels", ch("B", "/b", "Bearer b"), 201).body["id"].(float64)))
	a.expect("POST", "/api/v1/notification-channels/"+idb+"/test", nil, 200)
	testdb.Exec(t, dbURL, `UPDATE notification_channels SET secret = (SELECT secret FROM notification_channels WHERE id = $1) WHERE id = $2`, ida, idb)
	if r := a.call("POST", "/api/v1/notification-channels/"+idb+"/test", nil); r.status == 200 {
		t.Fatalf("swapped secret decrypted: %s", r.raw)
	}
	hook.mu.Lock()
	defer hook.mu.Unlock()
	for _, au := range hook.auth {
		if au == "Bearer secret-a" {
			t.Fatal("secret of channel A delivered through channel B")
		}
	}
}

// Webhook channels of older versions (URL in plain config, secret without AAD) keep working,
// are shown masked and get converted by the startup migration.
func TestWebhookURLMigration(t *testing.T) {
	e, dbURL := newEnvWithURL(t)
	a := e.adminClient()
	hook := newHook(t)
	legacyURL := hook.srv.URL + "/services/T1/B2/old-token"
	testdb.Exec(t, dbURL, `INSERT INTO notification_channels (name, type, config, secret) VALUES ('Old', 'webhook', $1, $2)`,
		`{"url": "`+legacyURL+`"}`, legacySeal(t, map[string]string{"authorization": "Bearer legacy"}))
	testdb.Exec(t, dbURL, `INSERT INTO notification_channels (name, type, config) VALUES ('NoAuth', 'webhook', $1)`,
		`{"url": "`+hook.srv.URL+`/plain"}`)
	list := a.expect("GET", "/api/v1/notification-channels", nil, 200)
	if bytes.Contains(list.raw, []byte("old-token")) || !bytes.Contains(list.raw, []byte(`"urlHint":"`+notify.MaskURL(legacyURL)+`"`)) {
		t.Fatalf("legacy URL not masked: %s", list.raw)
	}
	id := ""
	for _, c := range list.body["channels"].([]any) {
		if m := c.(map[string]any); m["name"] == "Old" {
			id = itoa(int64(m["id"].(float64)))
		}
	}
	// before the migration: still delivered
	a.expect("POST", "/api/v1/notification-channels/"+id+"/test", nil, 200)

	v, _ := vault.New(testVaultKey)
	n, err := MigrateWebhookURLs(context.Background(), e.st, v)
	if err != nil || n != 2 {
		t.Fatalf("migrated %d: %v", n, err)
	}
	if n, err := MigrateWebhookURLs(context.Background(), e.st, v); err != nil || n != 0 {
		t.Fatalf("second run: %d %v", n, err)
	}
	chs, _ := e.st.ListChannels(context.Background())
	for _, c := range chs {
		if bytes.Contains(c.Config, []byte(`"url"`)) || vault.Legacy(c.Secret) || len(c.Secret) == 0 {
			t.Fatalf("%s not converted: %s", c.Name, c.Config)
		}
		var sec notify.WebhookSecret
		if err := v.OpenRow(store.TableChannels, c.ID, c.Secret, &sec); err != nil || !strings.HasPrefix(sec.URL, hook.srv.URL) {
			t.Fatalf("%s: %+v %v", c.Name, sec, err)
		}
	}
	// after the migration: delivered to the same URL with the same authorization
	a.expect("POST", "/api/v1/notification-channels/"+id+"/test", nil, 200)
	hook.mu.Lock()
	defer hook.mu.Unlock()
	if len(hook.auth) != 2 || hook.auth[1] != "Bearer legacy" || hook.paths[1] != "/services/T1/B2/old-token" {
		t.Fatalf("%v %v", hook.auth, hook.paths)
	}
}

func TestAuditRedactsURLs(t *testing.T) {
	e, dbURL := newEnvWithURL(t)
	a := e.adminClient()
	tid := a.expect("POST", "/api/v1/tenants", map[string]string{"slug": "acme", "name": "Acme"}, 201).body["id"]
	a.expect("POST", "/api/v1/checks", map[string]any{"tenantId": tid, "name": "site", "type": "http",
		"target": "https://user:pa55@www.example.com/health?token=abc", "enabled": true}, 200)
	r := a.expect("GET", "/api/v1/audit", nil, 200)
	if bytes.Contains(r.raw, []byte("pa55")) || bytes.Contains(r.raw, []byte("token=abc")) || !bytes.Contains(r.raw, []byte("https://www.example.com/health")) {
		t.Fatalf("%s", r.raw)
	}

	// entries of older versions are cleaned up by migration 0025
	testdb.Exec(t, dbURL, `INSERT INTO audit_log (actor, action, target, details) VALUES
		('admin', 'check.saved', 'old', '{"type": "http", "target": "http://u:p@w@old.example:8080/x?k=v#f"}'),
		('admin', 'settings.extensions', '', '{"catalogUrl": "https://cat.example/index.json?token=t"}'),
		('admin', 'settings.ldap_updated', 'ldaps://bind:pw@dc.example', '{}'),
		('admin', 'check.saved', 'tcp', '{"type": "tcp", "target": "db.example:5432"}')`)
	sql, err := os.ReadFile("../store/migrations/0025_audit_redact_urls.sql")
	if err != nil {
		t.Fatal(err)
	}
	testdb.Exec(t, dbURL, string(sql))
	r = a.expect("GET", "/api/v1/audit", nil, 200)
	for _, leak := range []string{"u:p", "k=v", "#f", "token=t", "bind:pw"} {
		if bytes.Contains(r.raw, []byte(leak)) {
			t.Fatalf("%q left in %s", leak, r.raw)
		}
	}
	for _, kept := range []string{"http://old.example:8080/x", "https://cat.example/index.json", `"target":"ldaps://dc.example"`, "db.example:5432"} {
		if !bytes.Contains(r.raw, []byte(kept)) {
			t.Fatalf("%q missing in %s", kept, r.raw)
		}
	}
}
