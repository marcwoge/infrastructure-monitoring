// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package auth

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func TestPasswordPolicyAndHash(t *testing.T) {
	if _, err := HashPassword("short"); err != ErrPasswordTooShort {
		t.Fatalf("got %v", err)
	}
	if _, err := HashPassword(strings.Repeat("x", 73)); err != ErrPasswordTooLong {
		t.Fatalf("got %v", err)
	}
	// 10 runes but more bytes: still valid
	if err := ValidatePassword("ääääääääää"); err != nil {
		t.Fatal(err)
	}
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !CheckPassword(h, "correct horse battery") || CheckPassword(h, "wrong password!!") {
		t.Fatal("check failed")
	}
}

func TestTokens(t *testing.T) {
	a, _ := NewSessionToken()
	b, _ := NewSessionToken()
	if a == b || len(a) < 40 {
		t.Fatalf("weak session tokens %q %q", a, b)
	}
	tok, display, err := NewAgentToken()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(tok, AgentTokenPrefix) || !strings.HasPrefix(tok, display) || len(tok) != len(AgentTokenPrefix)+48 {
		t.Fatalf("bad agent token %q / %q", tok, display)
	}
	if !bytes.Equal(HashToken(tok), HashToken(tok)) || bytes.Equal(HashToken(a), HashToken(b)) {
		t.Fatal("hash not deterministic/unique")
	}
}

func TestThrottle(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	th := NewThrottle(3, time.Minute)
	th.now = func() time.Time { return now }

	for i := 0; i < 3; i++ {
		if !th.Allowed("k") {
			t.Fatalf("blocked after %d failures", i)
		}
		th.Fail("k")
	}
	if th.Allowed("k") {
		t.Fatal("must block after 3 failures")
	}
	if !th.Allowed("other") {
		t.Fatal("keys must be independent")
	}
	now = now.Add(61 * time.Second)
	if !th.Allowed("k") {
		t.Fatal("window must expire")
	}
	th.Fail("k")
	th.Reset("k")
	if !th.Allowed("k") {
		t.Fatal("reset must clear")
	}
}

// The cost is lowered only by UseFastHashingForTests; production hashes must stay at 12.
func TestProductionHashCost(t *testing.T) {
	h, err := HashPassword("long-enough-password")
	if err != nil {
		t.Fatal(err)
	}
	if c, _ := bcrypt.Cost([]byte(h)); c != 12 {
		t.Fatalf("bcrypt cost %d", c)
	}
}
