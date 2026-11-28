// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func secretsDir(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for n, c := range files {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(c+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestFromSecretsDir(t *testing.T) {
	dir := secretsDir(t, map[string]string{
		"postgres_password":    "p@ss/word",
		"wazuh_api_password":   "api-pw",
		"wazuh_admin_password": "admin-pw",
		"settings_key":         "ab",
		"ntfy_token":           "tk_x",
		"ntfy_app_password":    "app-pw",
	})
	cfg, err := FromEnv(env(map[string]string{
		"IRONWATCH_SECRETS_DIR":   dir,
		"IRONWATCH_WAZUH_API_URL": "https://wazuh.manager:55000/",
		"IRONWATCH_NTFY_URL":      "http://ntfy/",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(cfg.DatabaseURL, "postgres://ironwatch:p%40ss%2Fword@postgres:5432/ironwatch") {
		t.Fatalf("dsn %q", cfg.DatabaseURL)
	}
	if !cfg.Wazuh.Configured() || cfg.Wazuh.Password != "api-pw" || cfg.Wazuh.AdminPassword != "admin-pw" {
		t.Fatalf("wazuh %+v", cfg.Wazuh)
	}
	if cfg.SettingsKey != "ab" || cfg.NtfyURL != "http://ntfy" || cfg.NtfyToken != "tk_x" || cfg.NtfyAppPassword != "app-pw" {
		t.Fatalf("%+v", cfg)
	}
	if cfg.Wazuh.APIURL != "https://wazuh.manager:55000" || cfg.AdminUser != "admin" || cfg.CookieSecure {
		t.Fatalf("%+v", cfg)
	}
}

func TestExplicitDatabaseURL(t *testing.T) {
	cfg, err := FromEnv(env(map[string]string{
		"IRONWATCH_SECRETS_DIR":  t.TempDir(),
		"IRONWATCH_DATABASE_URL": "postgres://u:p@db/x",
	}))
	if err != nil || cfg.DatabaseURL != "postgres://u:p@db/x" || cfg.Wazuh.Configured() || cfg.NtfyURL != "" {
		t.Fatalf("%+v %v", cfg, err)
	}
}

func TestErrors(t *testing.T) {
	cases := map[string]map[string]string{
		"no database": {"IRONWATCH_SECRETS_DIR": "/does/not/exist"},
		"bad url":     {"IRONWATCH_DATABASE_URL": "postgres://x", "IRONWATCH_VM_URL": "vm:8428"},
		"bad bool":    {"IRONWATCH_DATABASE_URL": "postgres://x", "IRONWATCH_COOKIE_SECURE": "maybe"},
	}
	for name, m := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := FromEnv(env(m)); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}
