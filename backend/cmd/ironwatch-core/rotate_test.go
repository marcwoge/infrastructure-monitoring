// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ironwatch/internal/secrets"
	"ironwatch/internal/store"
	"ironwatch/internal/testdb"
	"ironwatch/internal/vault"
)

const oldKey = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

func legacySeal(t *testing.T, value any) []byte {
	t.Helper()
	key, _ := hex.DecodeString(oldKey)
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)
	plain, _ := json.Marshal(value)
	nonce := make([]byte, aead.NonceSize())
	_, _ = rand.Read(nonce)
	return aead.Seal(nonce, nonce, plain, nil)
}

func keyDir(t *testing.T, key string) string {
	dir := t.TempDir()
	for _, rel := range []string{"core/settings_key", "_init/settings_key"} {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(key), 0o400); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func readKey(t *testing.T, dir, rel string) string {
	b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

// seed stores sealed values of all kinds: new format and legacy (versions up to 0.1.20).
func seed(t *testing.T, st *store.Store, dbURL string) (chID, devID int64) {
	t.Helper()
	ctx := context.Background()
	v, _ := vault.New(oldKey)
	var err error
	chID, err = st.CreateChannel(ctx, store.ChannelInput{Name: "Hook", Type: "webhook", Config: json.RawMessage(`{}`), MinSeverity: "warning", Locale: "en",
		SealSecret: func(id int64) ([]byte, error) {
			return v.SealRow(store.TableChannels, id, map[string]string{"url": "https://h/x"})
		}})
	if err != nil {
		t.Fatal(err)
	}
	testdb.Exec(t, dbURL, `INSERT INTO tenants (slug, name) VALUES ('acme', 'Acme')`)
	testdb.Exec(t, dbURL, `INSERT INTO devices (tenant_id, name, address, secret) VALUES ((SELECT id FROM tenants WHERE slug = 'acme'), 'sw', '10.0.0.1', $1)`,
		legacySeal(t, map[string]string{"community": "c0mm"}))
	d, _ := st.ListDevices(ctx)
	devID = d[0].ID
	testdb.Exec(t, dbURL, `INSERT INTO users (username, display_name, password_hash, role, totp_secret) VALUES ('rot', 'U', 'x', 'admin', $1)`,
		legacySeal(t, []byte("totp-secret")))
	ldapSealed, _ := v.Seal(vault.SettingAAD("ldap"), "bind-pw")
	if err := st.PutSetting(ctx, "ldap", map[string]any{"url": "ldap://dc", "passwordSealed": ldapSealed}, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.PutSetting(ctx, "oidc", map[string]any{"issuer": "https://idp", "secretSealed": legacySeal(t, "client-secret")}, nil); err != nil {
		t.Fatal(err)
	}
	return chID, devID
}

// verify checks that every value opens with key (and only with it).
func verify(t *testing.T, st *store.Store, key string, chID, devID int64) {
	t.Helper()
	ctx := context.Background()
	v, _ := vault.New(key)
	old, _ := vault.New(oldKey)
	ch, _ := st.Channel(ctx, chID)
	var sec map[string]string
	if err := v.OpenRow(store.TableChannels, chID, ch.Secret, &sec); err != nil || sec["url"] != "https://h/x" {
		t.Fatalf("channel: %v %v", sec, err)
	}
	if err := old.OpenRow(store.TableChannels, chID, ch.Secret, &sec); err == nil {
		t.Fatal("old key still opens the channel secret")
	}
	d, _ := st.DeviceByID(ctx, devID)
	if vault.Legacy(d.Secret) {
		t.Fatal("device secret still in the legacy format")
	}
	if err := v.OpenRow(store.TableDevices, devID, d.Secret, &sec); err != nil || sec["community"] != "c0mm" {
		t.Fatalf("device: %v %v", sec, err)
	}
	users, _ := st.ListUsers(ctx)
	found := false
	for _, u := range users {
		if u.Username != "rot" {
			continue
		}
		found = true
		data, _ := st.TOTP(ctx, u.ID)
		var b []byte
		if err := v.OpenRow(store.TableUsers, u.ID, data.Secret, &b); err != nil || string(b) != "totp-secret" {
			t.Fatalf("totp: %q %v", b, err)
		}
	}
	if !found {
		t.Fatal("user missing")
	}
	for key, want := range map[string]string{"ldap": "bind-pw", "oidc": "client-secret"} {
		var m map[string]json.RawMessage
		if err := st.GetSetting(ctx, key, &m); err != nil {
			t.Fatal(err)
		}
		var sealed []byte
		_ = json.Unmarshal(m[store.SealedSettings[key]], &sealed)
		var s string
		if err := v.Open(vault.SettingAAD(key), sealed, &s); err != nil || s != want {
			t.Fatalf("%s: %q %v", key, s, err)
		}
	}
	var ldap map[string]any
	_ = st.GetSetting(ctx, "ldap", &ldap)
	if ldap["url"] != "ldap://dc" {
		t.Fatalf("other settings fields lost: %v", ldap)
	}
}

func TestRotateSettingsKey(t *testing.T) {
	st, dbURL := testdb.NewWithURL(t)
	chID, devID := seed(t, st, dbURL)
	dir := keyDir(t, oldKey)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	owners := secrets.Owners{SkipChown: true}

	n, err := rotateSettingsKey(context.Background(), log, dir, dbURL, owners)
	if err != nil || n != 5 {
		t.Fatalf("%d %v", n, err)
	}
	newKey := readKey(t, dir, "core/settings_key")
	if newKey == oldKey || len(newKey) != 64 || readKey(t, dir, "_init/settings_key") != newKey {
		t.Fatalf("key files not replaced: %q", newKey)
	}
	if _, err := os.Stat(filepath.Join(dir, "core", "settings_key.new")); !os.IsNotExist(err) {
		t.Fatal("pending key left behind")
	}
	verify(t, st, newKey, chID, devID)
}

// An interrupted rotation (database already re-encrypted, key files not yet replaced)
// is completed by running the command again.
func TestRotateSettingsKeyResume(t *testing.T) {
	st, dbURL := testdb.NewWithURL(t)
	chID, devID := seed(t, st, dbURL)
	dir := keyDir(t, oldKey)
	owners := secrets.Owners{SkipChown: true}
	pending, err := secrets.PendingSettingsKey(dir, owners)
	if err != nil {
		t.Fatal(err)
	}
	oldV, _ := vault.New(oldKey)
	newV, _ := vault.New(pending)
	if _, err := st.RewrapSecrets(context.Background(), func(aad string, data []byte) ([]byte, error) {
		return vault.Rewrap(newV, aad, data, oldV)
	}); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if _, err := rotateSettingsKey(context.Background(), log, dir, dbURL, owners); err != nil {
		t.Fatal(err)
	}
	if got := readKey(t, dir, "core/settings_key"); got != pending {
		t.Fatalf("resumed rotation installed another key")
	}
	verify(t, st, pending, chID, devID)
}

// A value that opens with neither key aborts the rotation without changing anything.
func TestRotateSettingsKeyAbortsOnForeignValue(t *testing.T) {
	st, dbURL := testdb.NewWithURL(t)
	chID, _ := seed(t, st, dbURL)
	other, _ := vault.New(strings.Repeat("cd", 32))
	foreign, _ := other.SealRow(store.TableChannels, chID, map[string]string{"url": "x"})
	testdb.Exec(t, dbURL, `UPDATE notification_channels SET secret = $1 WHERE id = $2`, foreign, chID)
	dir := keyDir(t, oldKey)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if _, err := rotateSettingsKey(context.Background(), log, dir, dbURL, secrets.Owners{SkipChown: true}); err == nil {
		t.Fatal("rotation with an undecryptable value succeeded")
	}
	if readKey(t, dir, "core/settings_key") != oldKey {
		t.Fatal("key replaced although the database was not re-encrypted")
	}
	d, _ := st.ListDevices(context.Background())
	if !vault.Legacy(d[0].Secret) {
		t.Fatal("partial re-encryption not rolled back")
	}
}
