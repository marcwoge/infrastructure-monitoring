// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package vault

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
)

const key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

// sealV1 produces the legacy format (no AAD) as stored by versions before 0.1.21.
func sealV1(t *testing.T, v *Vault, value any) []byte {
	t.Helper()
	plain, _ := json.Marshal(value)
	nonce := make([]byte, v.aead.NonceSize())
	_, _ = rand.Read(nonce)
	return v.aead.Seal(nonce, nonce, plain, nil)
}

func TestRoundTrip(t *testing.T) {
	v, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	in := map[string]string{"password": "s3cret"}
	a, err := v.SealRow("notification_channels", 1, in)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := v.SealRow("notification_channels", 1, in)
	if bytes.Equal(a, b) {
		t.Fatal("nonce must differ per seal")
	}
	if bytes.Contains(a, []byte("s3cret")) {
		t.Fatal("plaintext visible")
	}
	if Legacy(a) {
		t.Fatal("new seals must use the v2 format")
	}
	var out map[string]string
	if err := v.OpenRow("notification_channels", 1, a, &out); err != nil || out["password"] != "s3cret" {
		t.Fatalf("%v %v", out, err)
	}
}

func TestAADBindsRecord(t *testing.T) {
	v, _ := New(key)
	data, _ := v.SealRow("notification_channels", 1, "x")
	var s string
	for _, c := range []struct {
		table string
		id    int64
	}{{"notification_channels", 2}, {"devices", 1}, {"notification_channels", 11}} {
		if err := v.OpenRow(c.table, c.id, data, &s); err == nil {
			t.Fatalf("ciphertext of row 1 opened as %s/%d", c.table, c.id)
		}
	}
	set, _ := v.Seal(SettingAAD("ldap"), "pw")
	if err := v.Open(SettingAAD("oidc"), set, &s); err == nil {
		t.Fatal("ldap secret opened as oidc secret")
	}
	if err := v.Open(SettingAAD("ldap"), set, &s); err != nil || s != "pw" {
		t.Fatalf("%q %v", s, err)
	}
}

func TestLegacyStillReadable(t *testing.T) {
	v, _ := New(key)
	old := sealV1(t, v, map[string]string{"password": "old"})
	if !Legacy(old) {
		t.Fatal("v1 value not recognized")
	}
	var out map[string]string
	// v1 values are not bound: any record can read them (until re-sealed)
	if err := v.OpenRow("devices", 7, old, &out); err != nil || out["password"] != "old" {
		t.Fatalf("%v %v", out, err)
	}
	// a v1 value that happens to start with the magic bytes still opens
	nonce := make([]byte, v.aead.NonceSize())
	_, _ = rand.Read(nonce)
	copy(nonce, magic)
	plain, _ := json.Marshal("y")
	data := v.aead.Seal(append([]byte{}, nonce...), nonce, plain, nil)
	var s string
	if err := v.OpenRow("devices", 1, data, &s); err != nil || s != "y" {
		t.Fatalf("v1 with magic prefix: %q %v", s, err)
	}
}

func TestTamperAndWrongKey(t *testing.T) {
	v, _ := New(key)
	data, _ := v.SealRow("t", 1, "x")
	data[len(data)-1] ^= 1
	var s string
	if err := v.OpenRow("t", 1, data, &s); err == nil {
		t.Fatal("tampering not detected")
	}
	other, _ := New(strings.Repeat("ab", 32))
	data, _ = v.SealRow("t", 1, "x")
	if err := other.OpenRow("t", 1, data, &s); err == nil {
		t.Fatal("wrong key accepted")
	}
	if err := v.OpenRow("t", 1, []byte{1, 2}, &s); err == nil {
		t.Fatal("short input accepted")
	}
}

func TestRewrap(t *testing.T) {
	oldV, _ := New(key)
	newV, _ := New(strings.Repeat("ab", 32))
	aad := RowAAD("devices", 3)
	for _, data := range [][]byte{sealV1(t, oldV, "c1"), mustSeal(t, oldV, aad, "c1")} {
		out, err := Rewrap(newV, aad, data, oldV, newV)
		if err != nil {
			t.Fatal(err)
		}
		var s string
		if err := newV.Open(aad, out, &s); err != nil || s != "c1" {
			t.Fatalf("%q %v", s, err)
		}
		if err := oldV.Open(aad, out, &s); err == nil {
			t.Fatal("old key still opens the rewrapped value")
		}
		// idempotent: a second run (value already under the new key) works too
		if _, err := Rewrap(newV, aad, out, oldV, newV); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Rewrap(newV, aad, mustSeal(t, oldV, RowAAD("devices", 4), "x"), oldV, newV); err == nil {
		t.Fatal("value of another row rewrapped")
	}
}

func mustSeal(t *testing.T, v *Vault, aad string, value any) []byte {
	t.Helper()
	b, err := v.Seal(aad, value)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestBadKey(t *testing.T) {
	for _, k := range []string{"", "zz", strings.Repeat("a", 62)} {
		if _, err := New(k); err == nil {
			t.Fatalf("key %q accepted", k)
		}
	}
}
