// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// keygen, sign and verify end to end with a key generated in a temporary folder.
func TestSignTool(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "catalog-signing.key")
	index := filepath.Join(dir, "index.json")
	if err := os.WriteFile(index, []byte(`{"ironwatch":1,"extensions":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := run([]string{"keygen", "-out", key}, &out, &out); err != nil {
		t.Fatal(err)
	}
	pub := regexp.MustCompile(`ed25519:[A-Za-z0-9+/=]{44}`).FindString(out.String())
	if pub == "" {
		t.Fatalf("no public key in %q", out.String())
	}
	// an existing key is never overwritten
	if err := run([]string{"keygen", "-out", key}, &out, &out); err == nil {
		t.Fatal("key file overwritten")
	}
	if err := run([]string{"sign", "-key", key, index}, &out, &out); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(index + ".sig"); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"verify", "-pub", pub, index}, &out, &out); err != nil {
		t.Fatal(err)
	}
	// the key from the environment (CI secret)
	raw, _ := os.ReadFile(key)
	t.Setenv("IRONWATCH_CATALOG_KEY", string(raw))
	if err := run([]string{"sign", "-out", filepath.Join(dir, "env.sig"), index}, &out, &out); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"verify", "-pub", pub, "-sig", filepath.Join(dir, "env.sig"), index}, &out, &out); err != nil {
		t.Fatal(err)
	}
	// a changed index no longer verifies
	if err := os.WriteFile(index, []byte(`{"ironwatch":1,"extensions":[{}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"verify", "-pub", pub, index}, &out, &out); err == nil {
		t.Fatal("changed index verified")
	}
	if err := run(nil, &out, &out); err == nil {
		t.Fatal("no command accepted")
	}
}
