// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"ironwatch/internal/config"
	"ironwatch/internal/secrets"
	"ironwatch/internal/store"
	"ironwatch/internal/vault"
)

// runRotateKey re-encrypts every stored credential with a new settings key:
//
//	ironwatch-core rotate-settings-key DIR
//
// DIR is the secrets volume mounted writable (the core mounts it read-only). The core
// must be stopped. Order: new key to core/settings_key.new, database re-encrypted in one
// transaction, then the key files replaced. If the command is interrupted, running it
// again completes the rotation (values are opened with the old or the new key).
func runRotateKey(log *slog.Logger, args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: ironwatch-core rotate-settings-key DIR (the secrets volume, writable)")
	}
	dir := args[0]
	cfg, err := config.FromEnv(os.Getenv)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	n, err := rotateSettingsKey(ctx, log, dir, cfg.DatabaseURL, secrets.DefaultOwners)
	if err != nil {
		return err
	}
	log.Info("settings key rotated: start the core again", "values", n)
	return nil
}

func rotateSettingsKey(ctx context.Context, log *slog.Logger, dir, databaseURL string, owners secrets.Owners) (int, error) {
	oldKey, err := secrets.SettingsKey(dir)
	if err != nil {
		return 0, fmt.Errorf("current settings key: %w", err)
	}
	newKey, err := secrets.PendingSettingsKey(dir, owners)
	if err != nil {
		return 0, fmt.Errorf("new settings key: %w", err)
	}
	oldV, err := vault.New(oldKey)
	if err != nil {
		return 0, err
	}
	newV, err := vault.New(newKey)
	if err != nil {
		return 0, err
	}
	st, err := store.Open(ctx, databaseURL, 60*time.Second)
	if err != nil {
		return 0, err
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		return 0, err
	}
	n, err := st.RewrapSecrets(ctx, func(aad string, data []byte) ([]byte, error) {
		// old key first; the new one if an interrupted run already committed the database
		return vault.Rewrap(newV, aad, data, oldV, newV)
	})
	if err != nil {
		return 0, fmt.Errorf("re-encrypting (nothing changed, the old key stays valid): %w", err)
	}
	log.Info("database re-encrypted with the new key", "values", n)
	if err := secrets.CommitSettingsKey(dir, newKey, owners); err != nil {
		return n, fmt.Errorf("the database already uses the new key in core/settings_key.new, "+
			"but it could not be installed – run the command again: %w", err)
	}
	return n, nil
}
