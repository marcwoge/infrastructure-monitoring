// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package catalog

import (
	"crypto/ed25519"
	"strings"
	"testing"
)

// keys are generated at runtime: no private key is part of the repository.
func testKey(t *testing.T, name string) (TrustedKey, string) {
	t.Helper()
	pub, priv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return TrustedKey{Name: name, PublicKey: pub}, priv
}

func TestSignVerify(t *testing.T) {
	index := []byte(`{"ironwatch":1,"extensions":[]}`)
	pubA, privA := testKey(t, "Publisher A")
	pubB, privB := testKey(t, "Publisher B")
	keyA, err := ParsePrivateKey(privA)
	if err != nil {
		t.Fatal(err)
	}
	keyB, _ := ParsePrivateKey(privB)
	sig := Sign(keyA, index)

	k, err := Verify(index, sig, []TrustedKey{pubB, pubA})
	if err != nil || k.Name != "Publisher A" {
		t.Fatalf("valid signature: %+v %v", k, err)
	}
	if _, err := Verify(index, sig, []TrustedKey{pubB}); err == nil {
		t.Fatal("signature of an untrusted key accepted")
	}
	if _, err := Verify(append([]byte(" "), index...), sig, []TrustedKey{pubA}); err == nil {
		t.Fatal("changed index accepted")
	}
	// several signatures (key rotation) and comments
	both := "# rotated 2026\n" + string(Sign(keyB, index)) + "\n" + string(sig)
	if k, err := Verify(index, []byte(both), []TrustedKey{pubA}); err != nil || k.Name != "Publisher A" {
		t.Fatalf("rotation: %+v %v", k, err)
	}
	for name, file := range map[string]string{"empty": "", "comment only": "# nothing\n", "garbage": "not base64!", "short": "AAAA"} {
		if _, err := Verify(index, []byte(file), []TrustedKey{pubA}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Verify(index, sig, nil); err == nil {
		t.Fatal("no keys: accepted")
	}
}

func TestKeys(t *testing.T) {
	pub, priv := testKey(t, "x")
	if !strings.HasPrefix(pub.PublicKey, KeyPrefix) || !strings.HasPrefix(priv, KeyPrefix) {
		t.Fatalf("%s %s", pub.PublicKey, priv)
	}
	k, _ := ParsePrivateKey(priv)
	if FormatPublicKey(k.Public().(ed25519.PublicKey)) != pub.PublicKey {
		t.Fatal("private key does not match public key")
	}
	// the prefix is optional
	if _, err := ParsePublicKey(strings.TrimPrefix(pub.PublicKey, KeyPrefix)); err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePublicKey("ed25519:%%%"); err == nil {
		t.Fatal("invalid base64 accepted")
	}

	out, err := ValidateKeys([]TrustedKey{{Name: "  A  ", PublicKey: strings.TrimPrefix(pub.PublicKey, KeyPrefix)}})
	if err != nil || out[0].Name != "A" || out[0].PublicKey != pub.PublicKey {
		t.Fatalf("%+v %v", out, err)
	}
	if _, err := ValidateKeys([]TrustedKey{pub, {Name: "again", PublicKey: pub.PublicKey}}); err == nil {
		t.Fatal("duplicate key accepted")
	}
	if _, err := ValidateKeys([]TrustedKey{{Name: "bad", PublicKey: "ed25519:AAAA"}}); err == nil {
		t.Fatal("short key accepted")
	}
}

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"1.0.1", "1.0.0", true},
		{"1.0.0", "1.0.0", false},
		{"1.0.0", "1.0.1", false},
		{"1.10.0", "1.9.9", true},
		{"2.0", "1.9.9", true},
		{"1.0.0", "1.0.0-rc.1", true},
		{"1.0.0-rc.2", "1.0.0-rc.1", true},
		{"1.0.0-rc.10", "1.0.0-rc.9", true},
		{"1.0.0-beta", "1.0.0-alpha", true},
		{"1.0.0-rc.1", "1.0.0", false},
		{"v1.2.0", "1.1.0", true},
		{"1.0.0+build.5", "1.0.0", false},
		{"garbage", "1.0.0", false},
		{"1.0.0", "garbage", true},
	} {
		if got := Newer(c.a, c.b); got != c.want {
			t.Errorf("Newer(%q, %q) = %v", c.a, c.b, got)
		}
	}
}
