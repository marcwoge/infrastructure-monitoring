// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package secrets

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func read(t *testing.T, dir, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestInitCreatesEverythingOnce(t *testing.T) {
	dir := t.TempDir()
	created, err := Init(dir, Owners{SkipChown: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(created) < 20 {
		t.Fatalf("expected many files, got %v", created)
	}

	// consumers receive the same values as the master copies
	pairs := map[string]string{
		"postgres/password":                  "_init/postgres_password",
		"core/postgres_password":             "_init/postgres_password",
		"core/wazuh_api_password":            "_init/wazuh_api_password",
		"wazuh-manager/api_password":         "_init/wazuh_api_password",
		"wazuh-dashboard/api_password":       "_init/wazuh_api_password",
		"wazuh-manager/indexer_password":     "_init/wazuh_indexer_admin_password",
		"wazuh-dashboard/indexer_password":   "_init/wazuh_indexer_admin_password",
		"core/wazuh_admin_password":          "_init/wazuh_indexer_admin_password",
		"core/wazuh_indexer_password":        "_init/wazuh_indexer_readonly_password",
		"wazuh-dashboard/dashboard_password": "_init/wazuh_dashboard_password",
		"core/settings_key":                  "_init/settings_key",
		"core/ntfy_token":                    "_init/ntfy_token",
		"core/ntfy_app_password":             "_init/ntfy_app_password",
		"core/collector_token":               "_init/collector_token",
		"collector/token":                    "_init/collector_token",
		"victoriametrics/password":           "_init/victoriametrics_password",
		"core/victoriametrics_password":      "_init/victoriametrics_password",
		"collector/victoriametrics_password": "_init/victoriametrics_password",
		"alloy/victoriametrics_password":     "_init/victoriametrics_password",
		"victorialogs/password":              "_init/victorialogs_password",
		"core/victorialogs_password":         "_init/victorialogs_password",
		"collector/victorialogs_password":    "_init/victorialogs_password",
		"alloy/victorialogs_password":        "_init/victorialogs_password",
		"victoriametrics/delete_key":         "_init/victoriametrics_delete_key",
		"wazuh-manager/authd_pass":           "_init/wazuh_enrollment_password",
		"core/wazuh_enrollment_password":     "_init/wazuh_enrollment_password",
	}
	for consumer, master := range pairs {
		if read(t, dir, consumer) != read(t, dir, master) {
			t.Errorf("%s differs from %s", consumer, master)
		}
	}

	before := read(t, dir, "_init/postgres_password") + read(t, dir, "wazuh-indexer/indexer.pem")
	again, err := Init(dir, Owners{SkipChown: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(again) != 0 {
		t.Fatalf("second run must not create files, created %v", again)
	}
	if after := read(t, dir, "_init/postgres_password") + read(t, dir, "wazuh-indexer/indexer.pem"); after != before {
		t.Fatal("second run changed existing secrets")
	}
}

// Installations from before the enrollment password get one on the next start, without touching the rest.
func TestInitAddsEnrollmentPasswordOnUpgrade(t *testing.T) {
	dir := t.TempDir()
	if _, err := Init(dir, Owners{SkipChown: true}); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"_init/wazuh_enrollment_password", "wazuh-manager/authd_pass", "core/wazuh_enrollment_password"} {
		if err := os.Remove(filepath.Join(dir, filepath.FromSlash(rel))); err != nil {
			t.Fatal(err)
		}
	}
	api := read(t, dir, "core/wazuh_api_password")
	created, err := Init(dir, Owners{SkipChown: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(created) != 3 {
		t.Fatalf("expected the three enrollment password files, got %v", created)
	}
	pw := read(t, dir, "wazuh-manager/authd_pass")
	if len(pw) != 32 || pw != read(t, dir, "core/wazuh_enrollment_password") {
		t.Fatalf("enrollment password %q not shared with the core", pw)
	}
	if read(t, dir, "core/wazuh_api_password") != api {
		t.Fatal("upgrade changed an existing secret")
	}
}

func TestInternalUsersHashes(t *testing.T) {
	dir := t.TempDir()
	if _, err := Init(dir, Owners{SkipChown: true}); err != nil {
		t.Fatal(err)
	}
	yml := read(t, dir, "wazuh-indexer/internal_users.yml")
	hashes := regexp.MustCompile(`hash: "([^"]+)"`).FindAllStringSubmatch(yml, -1)
	if len(hashes) != 2 || strings.Contains(yml, "kibanaro") {
		t.Fatalf("unexpected users file:\n%s", yml)
	}
	admin := read(t, dir, "_init/wazuh_indexer_admin_password")
	dash := read(t, dir, "_init/wazuh_dashboard_password")
	if bcrypt.CompareHashAndPassword([]byte(hashes[0][1]), []byte(admin)) != nil {
		t.Error("admin hash does not match")
	}
	if bcrypt.CompareHashAndPassword([]byte(hashes[1][1]), []byte(dash)) != nil {
		t.Error("kibanaserver hash does not match")
	}
}

// The core's read-only indexer user is provisioned from a bcrypt hash (the indexer never sees the plaintext).
func TestReadonlyPasswordHash(t *testing.T) {
	dir := t.TempDir()
	if _, err := Init(dir, Owners{SkipChown: true}); err != nil {
		t.Fatal(err)
	}
	pw := read(t, dir, "_init/wazuh_indexer_readonly_password")
	if pw == "" || pw == read(t, dir, "_init/wazuh_indexer_admin_password") {
		t.Fatal("read-only password must exist and differ from the admin password")
	}
	if pw != read(t, dir, "core/wazuh_indexer_password") {
		t.Fatal("core does not receive the read-only password")
	}
	hash := read(t, dir, "wazuh-indexer/readonly_password_hash")
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(pw)) != nil {
		t.Fatal("readonly_password_hash does not match the read-only password")
	}
}

func TestCertificates(t *testing.T) {
	dir := t.TempDir()
	if _, err := Init(dir, Owners{SkipChown: true}); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(read(t, dir, "wazuh-indexer/root-ca.pem"))) {
		t.Fatal("bad CA")
	}

	cases := []struct{ dir, name, dns, dn string }{
		{"wazuh-indexer", "indexer", "wazuh.indexer", "CN=wazuh.indexer,OU=Wazuh,O=Ironwatch"},
		{"wazuh-indexer", "admin", "", "CN=admin,OU=Wazuh,O=Ironwatch"},
		{"wazuh-dashboard", "dashboard", "wazuh.dashboard", "CN=wazuh.dashboard,OU=Wazuh,O=Ironwatch"},
		{"wazuh-manager", "filebeat", "wazuh.manager", "CN=wazuh.manager,OU=Wazuh,O=Ironwatch"},
		{"wazuh-manager", "api", "wazuh.manager", "CN=wazuh.manager,OU=Wazuh,O=Ironwatch"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			certPEM := read(t, dir, c.dir+"/"+c.name+".pem")
			keyPEM := read(t, dir, c.dir+"/"+c.name+".key")
			if _, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM)); err != nil {
				t.Fatalf("key pair: %v", err)
			}
			if !strings.Contains(keyPEM, "BEGIN PRIVATE KEY") {
				t.Fatal("key must be PKCS#8 (required by OpenSearch)")
			}
			b, _ := pem.Decode([]byte(certPEM))
			cert, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			if got := cert.Subject.String(); got != c.dn {
				t.Fatalf("DN %q, want %q", got, c.dn)
			}
			opts := x509.VerifyOptions{Roots: pool, DNSName: c.dns, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}
			if _, err := cert.Verify(opts); err != nil {
				t.Fatalf("verify: %v", err)
			}
		})
	}
}

func TestGeneratePassword(t *testing.T) {
	classes := []*regexp.Regexp{
		regexp.MustCompile(`[a-z]`), regexp.MustCompile(`[A-Z]`),
		regexp.MustCompile(`[0-9]`), regexp.MustCompile(`[.\-_]`),
	}
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		pw, err := GeneratePassword(32)
		if err != nil {
			t.Fatal(err)
		}
		if len(pw) != 32 || !regexp.MustCompile(`^[A-Za-z][A-Za-z0-9.\-_]+$`).MatchString(pw) {
			t.Fatalf("bad charset/length: %q", pw)
		}
		for _, c := range classes {
			if !c.MatchString(pw) {
				t.Fatalf("%q misses class %s", pw, c)
			}
		}
		if seen[pw] {
			t.Fatal("duplicate password")
		}
		seen[pw] = true
	}
	if _, err := GeneratePassword(4); err == nil {
		t.Fatal("expected error for short length")
	}
}

func TestNtfyConfig(t *testing.T) {
	dir := t.TempDir()
	if _, err := Init(dir, Owners{SkipChown: true}); err != nil {
		t.Fatal(err)
	}
	token := read(t, dir, "_init/ntfy_token")
	if !regexp.MustCompile(`^tk_[a-z0-9]{29}$`).MatchString(token) {
		t.Fatalf("bad ntfy token %q", token)
	}
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(read(t, dir, "_init/settings_key")) {
		t.Fatal("settings key must be 32 random bytes in hex")
	}
	yml := read(t, dir, "ntfy/server.yml")
	for _, want := range []string{`auth-default-access: "deny-all"`, "ironwatch-core:ironwatch-*:wo", "app:ironwatch-*:ro", "ironwatch-core:" + token} {
		if !strings.Contains(yml, want) {
			t.Errorf("server.yml misses %q", want)
		}
	}
	hash := regexp.MustCompile(`"app:([^:]+):user"`).FindStringSubmatch(yml)
	if hash == nil || bcrypt.CompareHashAndPassword([]byte(hash[1]), []byte(read(t, dir, "_init/ntfy_app_password"))) != nil {
		t.Fatal("app user hash does not match the generated password")
	}
}
