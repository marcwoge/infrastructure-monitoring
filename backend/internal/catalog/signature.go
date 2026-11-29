// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package catalog

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// Publisher signatures: a catalog publisher signs index.json with an Ed25519 key and publishes the signature as
// index.json.sig next to it (detached). The index lists the SHA256 of every package, so the signature covers the
// packages too. A signature file holds one base64 signature per line (several lines while a key is rotated);
// empty lines and lines starting with # are ignored.

// SignatureSuffix is appended to the catalog URL to find the detached signature.
const SignatureSuffix = ".sig"

// KeyPrefix marks a public or private key in text form ("ed25519:<base64>").
const KeyPrefix = "ed25519:"

// Signature states of a catalog (and of packages installed from it).
const (
	StatusBuiltin  = "builtin"  // the catalog built into this release (needs no signature)
	StatusVerified = "verified" // signed with a trusted publisher key
	StatusUnsigned = "unsigned" // no signature, or no trusted key configured to check it
	StatusInvalid  = "invalid"  // signature present but not valid for any trusted key: nothing is installed
)

// TrustedKey is a publisher key an administrator trusts for a catalog.
type TrustedKey struct {
	Name      string `json:"name"`
	PublicKey string `json:"publicKey"`
}

// ParsePublicKey reads a public key "ed25519:<base64>" (the prefix is optional).
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	raw, err := decodeKey(s)
	if err != nil {
		return nil, err
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("an Ed25519 public key has %d bytes, got %d", ed25519.PublicKeySize, len(raw))
	}
	return ed25519.PublicKey(raw), nil
}

// ParsePrivateKey reads a private key "ed25519:<base64>" as written by GenerateKey (the 32-byte seed; the 64-byte
// form of crypto/ed25519 is accepted as well).
func ParsePrivateKey(s string) (ed25519.PrivateKey, error) {
	raw, err := decodeKey(s)
	if err != nil {
		return nil, err
	}
	switch len(raw) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(raw), nil
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(raw), nil
	}
	return nil, fmt.Errorf("an Ed25519 private key has %d bytes, got %d", ed25519.SeedSize, len(raw))
}

func decodeKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, KeyPrefix)
	if s == "" {
		return nil, errors.New("empty key")
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, errors.New("the key is not valid base64")
	}
	return raw, nil
}

// FormatPublicKey writes a public key in text form.
func FormatPublicKey(pub ed25519.PublicKey) string {
	return KeyPrefix + base64.StdEncoding.EncodeToString(pub)
}

// GenerateKey creates a new key pair in text form (private: the seed).
func GenerateKey() (public, private string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return FormatPublicKey(pub), KeyPrefix + base64.StdEncoding.EncodeToString(priv.Seed()), nil
}

// Sign returns the content of a signature file for index.
func Sign(priv ed25519.PrivateKey, index []byte) []byte {
	return []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(priv, index)) + "\n")
}

// ValidateKeys checks trusted keys (names are trimmed; a key may be listed once).
func ValidateKeys(keys []TrustedKey) ([]TrustedKey, error) {
	out := make([]TrustedKey, 0, len(keys))
	seen := map[string]bool{}
	for i, k := range keys {
		pub, err := ParsePublicKey(k.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("key %d: %w", i+1, err)
		}
		text := FormatPublicKey(pub)
		if seen[text] {
			return nil, fmt.Errorf("key %d is listed twice", i+1)
		}
		seen[text] = true
		name := strings.TrimSpace(k.Name)
		if len(name) > 100 {
			return nil, fmt.Errorf("key %d: name longer than 100 characters", i+1)
		}
		out = append(out, TrustedKey{Name: name, PublicKey: text})
	}
	return out, nil
}

// Verify checks a signature file against index. It returns the trusted key that signed it, or an error when the
// file holds no signature valid for any of the keys.
func Verify(index, sigFile []byte, keys []TrustedKey) (TrustedKey, error) {
	var sigs [][]byte
	sc := bufio.NewScanner(bytes.NewReader(sigFile))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		sig, err := base64.StdEncoding.DecodeString(line)
		if err != nil || len(sig) != ed25519.SignatureSize {
			return TrustedKey{}, errors.New("the signature file is malformed")
		}
		sigs = append(sigs, sig)
	}
	if err := sc.Err(); err != nil {
		return TrustedKey{}, errors.New("the signature file is malformed")
	}
	if len(sigs) == 0 {
		return TrustedKey{}, errors.New("the signature file holds no signature")
	}
	for _, k := range keys {
		pub, err := ParsePublicKey(k.PublicKey)
		if err != nil {
			continue
		}
		for _, sig := range sigs {
			if ed25519.Verify(pub, index, sig) {
				return k, nil
			}
		}
	}
	return TrustedKey{}, errors.New("the catalog signature is not valid for any trusted publisher key")
}
