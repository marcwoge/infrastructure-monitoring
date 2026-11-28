// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

// Package vault encrypts secrets (e.g. SMTP passwords, bot tokens) before they
// are stored in the database, using AES-256-GCM with a key from the secrets volume.
//
// Two formats exist:
//
//	v1 (legacy): nonce || ciphertext, no associated data
//	v2:          "IWV2" || nonce || ciphertext, sealed with associated data (AAD)
//
// The AAD binds a ciphertext to the record it belongs to (table and row ID, see
// RowAAD and SettingAAD): copied into another row it no longer decrypts. New
// values are always sealed as v2; v1 values are still read and get re-sealed on
// the next save or by the key rotation (ironwatch-core rotate-settings-key).
package vault

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
)

// magic marks the v2 format (AAD-bound).
var magic = []byte("IWV2")

type Vault struct {
	aead cipher.AEAD
}

// New creates a vault from a 32-byte key given as 64 hex characters.
func New(hexKey string) (*Vault, error) {
	key, err := hex.DecodeString(hexKey)
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("vault key must be 64 hex characters")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Vault{aead: aead}, nil
}

// RowAAD is the associated data for a secret stored in a table row.
func RowAAD(table string, id int64) string {
	return "ironwatch:" + table + ":" + strconv.FormatInt(id, 10)
}

// SettingAAD is the associated data for a secret inside a settings entry (table settings, key = row).
func SettingAAD(key string) string {
	return "ironwatch:settings:" + key
}

// Seal encrypts value (JSON-encoded) bound to aad (v2 format).
func (v *Vault) Seal(aad string, value any) ([]byte, error) {
	plain, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return v.sealRaw(aad, plain)
}

func (v *Vault) sealRaw(aad string, plain []byte) ([]byte, error) {
	nonce := make([]byte, v.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(magic)+len(nonce)+len(plain)+v.aead.Overhead())
	out = append(out, magic...)
	out = append(out, nonce...)
	return v.aead.Seal(out, nonce, plain, []byte(aad)), nil
}

// SealRow seals a secret for the row id of table.
func (v *Vault) SealRow(table string, id int64, value any) ([]byte, error) {
	return v.Seal(RowAAD(table, id), value)
}

// Open decrypts data produced by Seal with the same aad into out. Legacy values
// without AAD (v1) are accepted too.
func (v *Vault) Open(aad string, data []byte, out any) error {
	plain, err := v.openRaw(aad, data)
	if err != nil {
		return err
	}
	return json.Unmarshal(plain, out)
}

// OpenRow opens a secret stored in the row id of table.
func (v *Vault) OpenRow(table string, id int64, data []byte, out any) error {
	return v.Open(RowAAD(table, id), data, out)
}

var errDecrypt = errors.New("vault: decryption failed (wrong key, wrong record or corrupted data)")

func (v *Vault) openRaw(aad string, data []byte) ([]byte, error) {
	n := v.aead.NonceSize()
	if bytes.HasPrefix(data, magic) && len(data) >= len(magic)+n {
		d := data[len(magic):]
		if plain, err := v.aead.Open(nil, d[:n], d[n:], []byte(aad)); err == nil {
			return plain, nil
		}
		// a v1 value may start with the magic bytes by chance (random nonce): try it as v1 below
	}
	if len(data) < n {
		return nil, errors.New("vault: ciphertext too short")
	}
	plain, err := v.aead.Open(nil, data[:n], data[n:], nil)
	if err != nil {
		return nil, errDecrypt
	}
	return plain, nil
}

// Legacy reports whether data is in the v1 format (not bound to a record).
func Legacy(data []byte) bool {
	return len(data) > 0 && !bytes.HasPrefix(data, magic)
}

// Rewrap re-encrypts data for aad with the vault to, opening it with the first
// of from that can (used by the key rotation: old key, or the new key if a previous
// run was interrupted after the database was updated).
func Rewrap(to *Vault, aad string, data []byte, from ...*Vault) ([]byte, error) {
	var lastErr error = errDecrypt
	for _, f := range from {
		plain, err := f.openRaw(aad, data)
		if err != nil {
			lastErr = err
			continue
		}
		return to.sealRaw(aad, plain)
	}
	return nil, lastErr
}
