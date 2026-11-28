// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package auth

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

// RFC 6238 appendix B (SHA1 seed), truncated to 6 digits.
func TestTOTPVectors(t *testing.T) {
	secret := []byte("12345678901234567890")
	for unix, want := range map[int64]string{59: "287082", 1111111109: "081804", 1234567890: "005924", 2000000000: "279037"} {
		if got := totpCode(secret, TOTPStep(time.Unix(unix, 0))); got != want {
			t.Errorf("t=%d: %s, want %s", unix, got, want)
		}
	}
}

func TestCheckTOTP(t *testing.T) {
	secret, _ := NewTOTPSecret()
	now := time.Unix(1_800_000_000, 0)
	code := totpCode(secret, TOTPStep(now))
	if step, ok := CheckTOTP(secret, " "+code[:3]+" "+code[3:], now); !ok || step != TOTPStep(now) {
		t.Fatal("current code rejected")
	}
	if _, ok := CheckTOTP(secret, code, now.Add(30*time.Second)); !ok {
		t.Fatal("previous step must be accepted (clock drift)")
	}
	if _, ok := CheckTOTP(secret, code, now.Add(90*time.Second)); ok {
		t.Fatal("old code accepted")
	}
	for _, bad := range []string{"", "12345", "1234567", "abcdef"} {
		if _, ok := CheckTOTP(secret, bad, now); ok {
			t.Fatalf("%q accepted", bad)
		}
	}
}

func TestTOTPURIAndText(t *testing.T) {
	secret := []byte("12345678901234567890")
	uri := TOTPURI(secret, "Ironwatch Demo", "anna")
	if !strings.HasPrefix(uri, "otpauth://totp/Ironwatch%20Demo:anna?") || !strings.Contains(uri, "secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ") {
		t.Fatal(uri)
	}
	if got := TOTPSecretText(secret); got != "GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ" {
		t.Fatal(got)
	}
}

func TestRecoveryCodes(t *testing.T) {
	codes, err := NewRecoveryCodes()
	if err != nil || len(codes) != RecoveryCodeCount {
		t.Fatal(err, codes)
	}
	seen := map[string]bool{}
	for _, c := range codes {
		if len(c) != 11 || c[5] != '-' || seen[c] {
			t.Fatalf("bad code %q", c)
		}
		seen[c] = true
	}
	if !bytes.Equal(HashRecoveryCode(codes[0]), HashRecoveryCode(" "+strings.ToUpper(strings.ReplaceAll(codes[0], "-", ""))+" ")) {
		t.Fatal("normalization")
	}
}
