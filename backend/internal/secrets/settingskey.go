// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package secrets

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Files of the settings key (encrypts credentials stored in the database). During a key
// rotation the new key waits in core/settings_key.new until the database is re-encrypted;
// an interrupted rotation is completed by running it again.
const (
	settingsKeyCore    = "core/settings_key"
	settingsKeyInit    = "_init/settings_key"
	settingsKeyPending = "core/settings_key.new"
)

// SettingsKey reads the current settings key from the secrets volume dir.
func SettingsKey(dir string) (string, error) {
	b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(settingsKeyCore)))
	if err != nil {
		return "", err
	}
	k := strings.TrimSpace(string(b))
	if k == "" {
		return "", fmt.Errorf("%s is empty", settingsKeyCore)
	}
	return k, nil
}

// PendingSettingsKey returns the new key of a rotation: the one of an interrupted run,
// or a new random key that is stored in core/settings_key.new first (so it is never lost
// once the database uses it).
func PendingSettingsKey(dir string, owners Owners) (string, error) {
	p := filepath.Join(dir, filepath.FromSlash(settingsKeyPending))
	if b, err := os.ReadFile(p); err == nil {
		if k := strings.TrimSpace(string(b)); k != "" {
			return k, nil
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	k := hex.EncodeToString(b)
	if err := writeKeyFile(dir, settingsKeyPending, k, owners.Core, owners); err != nil {
		return "", err
	}
	return k, nil
}

// CommitSettingsKey makes key the settings key (core copy and master copy in _init) and
// removes the pending file. Each file is replaced atomically.
func CommitSettingsKey(dir, key string, owners Owners) error {
	if err := writeKeyFile(dir, settingsKeyInit, key, owners.Root, owners); err != nil {
		return err
	}
	if err := writeKeyFile(dir, settingsKeyCore, key, owners.Core, owners); err != nil {
		return err
	}
	err := os.Remove(filepath.Join(dir, filepath.FromSlash(settingsKeyPending)))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// writeKeyFile replaces rel with content (0400, owned by uid) via a temporary file and rename.
func writeKeyFile(dir, rel, content string, uid int, owners Owners) error {
	p := filepath.Join(dir, filepath.FromSlash(rel))
	tmp := p + ".tmp"
	_ = os.Remove(tmp)
	if err := os.WriteFile(tmp, []byte(content), 0o400); err != nil {
		return err
	}
	if !owners.SkipChown {
		if err := os.Lchown(tmp, uid, uid); err != nil {
			_ = os.Remove(tmp)
			return err
		}
	}
	if err := os.Rename(tmp, p); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
