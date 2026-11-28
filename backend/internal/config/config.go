// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

// Package config reads the core's bootstrap configuration.
//
// Operators only set IRONWATCH_ADMIN_PASSWORD (first start). Everything else is
// either wired by docker-compose or configured in the web UI; internal
// credentials are read from the secrets directory created by `ironwatch-core init`.
package config

import (
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// SupportedLocales lists the UI/notification languages shipped with the platform.
var SupportedLocales = []string{"de", "en"}

type Wazuh struct {
	APIURL   string
	User     string
	Password string
	// InsecureTLS skips certificate verification for the Wazuh API
	// (the manager uses a self-signed certificate inside the stack network).
	InsecureTLS bool
	// AdminPassword is the indexer/dashboard admin superuser password. It is no longer used for the core's
	// own queries (those use the read-only IndexerUser); it is only shown to Ironwatch admins on request.
	AdminPassword string
	// EnrollmentPassword lets Wazuh agents enroll (wazuh-authd); admins insert it into the install commands.
	EnrollmentPassword string
	// IndexerURL is the Wazuh indexer (security events, vulnerabilities); IndexerCAFile its CA.
	IndexerURL    string
	IndexerCAFile string
	// IndexerUser/IndexerPassword are the read-only account the core uses for its indexer queries (M4).
	IndexerUser     string
	IndexerPassword string
}

func (w Wazuh) Configured() bool { return w.APIURL != "" && w.Password != "" }

type Config struct {
	HTTPAddr           string
	DatabaseURL        string
	VictoriaMetricsURL string
	VictoriaLogsURL    string
	// Basic auth for VictoriaMetrics and VictoriaLogs (user UpstreamUser; empty = no authentication)
	VictoriaMetricsPassword string
	VictoriaLogsPassword    string
	Wazuh                   Wazuh

	// Initial admin account, only used while no user exists.
	AdminUser     string
	AdminPassword string

	// CookieSecure must be true when the UI is served via HTTPS.
	CookieSecure bool

	// SettingsKey encrypts channel credentials in the database (hex, 32 bytes).
	SettingsKey string

	// Bundled ntfy push server (empty URL = not deployed).
	NtfyURL         string
	NtfyToken       string
	NtfyAppPassword string
	// Address of the bundled ntfy server as seen by phones (hint in the UI).
	NtfyPublicURL  string
	NtfyPublicPort string
	// RunnerDir contains the site collector runner binaries served under /install/runner/.
	RunnerDir string

	// CollectorToken authenticates the central collector (Alloy inside the stack).
	CollectorToken string
}

// FromEnv builds the configuration from IRONWATCH_* variables and the secrets directory.
// getenv is injected so tests do not depend on the process environment.
func FromEnv(getenv func(string) string) (Config, error) {
	get := func(key, def string) string {
		if v := strings.TrimSpace(getenv(key)); v != "" {
			return v
		}
		return def
	}
	boolean := func(key string, def bool) (bool, error) {
		v, err := strconv.ParseBool(get(key, strconv.FormatBool(def)))
		if err != nil {
			return false, fmt.Errorf("%s: %w", key, err)
		}
		return v, nil
	}

	insecure, err := boolean("IRONWATCH_WAZUH_INSECURE_TLS", false)
	if err != nil {
		return Config{}, err
	}
	cookieSecure, err := boolean("IRONWATCH_COOKIE_SECURE", false)
	if err != nil {
		return Config{}, err
	}

	secretsDir := get("IRONWATCH_SECRETS_DIR", "/run/ironwatch/core")
	secret := func(name string) (string, error) {
		b, err := os.ReadFile(filepath.Join(secretsDir, name))
		if errors.Is(err, fs.ErrNotExist) {
			return "", nil
		}
		return strings.TrimSpace(string(b)), err
	}

	cfg := Config{
		HTTPAddr:           get("IRONWATCH_HTTP_ADDR", ":8080"),
		DatabaseURL:        get("IRONWATCH_DATABASE_URL", ""),
		VictoriaMetricsURL: strings.TrimRight(get("IRONWATCH_VM_URL", "http://victoriametrics:8428"), "/"),
		VictoriaLogsURL:    strings.TrimRight(get("IRONWATCH_VL_URL", "http://victorialogs:9428"), "/"),
		Wazuh: Wazuh{
			APIURL:      strings.TrimRight(get("IRONWATCH_WAZUH_API_URL", ""), "/"),
			IndexerURL:  strings.TrimRight(get("IRONWATCH_WAZUH_INDEXER_URL", ""), "/"),
			IndexerUser: get("IRONWATCH_WAZUH_INDEXER_USER", "ironwatch"),
			User:        get("IRONWATCH_WAZUH_API_USER", "wazuh-wui"),
			InsecureTLS: insecure,
		},
		AdminUser:     strings.ToLower(get("IRONWATCH_ADMIN_USER", "admin")),
		AdminPassword: getenv("IRONWATCH_ADMIN_PASSWORD"),
		CookieSecure:  cookieSecure,
	}

	if cfg.DatabaseURL == "" {
		pw, err := secret("postgres_password")
		if err != nil {
			return Config{}, fmt.Errorf("read postgres password: %w", err)
		}
		if pw == "" {
			return Config{}, fmt.Errorf("no database configured: set IRONWATCH_DATABASE_URL or run `ironwatch-core init`")
		}
		u := url.URL{
			Scheme:   "postgres",
			User:     url.UserPassword(get("IRONWATCH_DB_USER", "ironwatch"), pw),
			Host:     get("IRONWATCH_DB_HOST", "postgres:5432"),
			Path:     get("IRONWATCH_DB_NAME", "ironwatch"),
			RawQuery: "sslmode=disable",
		}
		cfg.DatabaseURL = u.String()
	}

	if cfg.Wazuh.Password, err = secret("wazuh_api_password"); err != nil {
		return Config{}, err
	}
	if cfg.Wazuh.AdminPassword, err = secret("wazuh_admin_password"); err != nil {
		return Config{}, err
	}
	if cfg.Wazuh.IndexerPassword, err = secret("wazuh_indexer_password"); err != nil {
		return Config{}, err
	}
	if cfg.Wazuh.EnrollmentPassword, err = secret("wazuh_enrollment_password"); err != nil {
		return Config{}, err
	}
	cfg.Wazuh.IndexerCAFile = filepath.Join(secretsDir, "root-ca.pem")
	if cfg.SettingsKey, err = secret("settings_key"); err != nil {
		return Config{}, err
	}
	cfg.NtfyURL = strings.TrimRight(get("IRONWATCH_NTFY_URL", ""), "/")
	cfg.NtfyPublicURL = strings.TrimRight(get("IRONWATCH_NTFY_PUBLIC_URL", ""), "/")
	cfg.NtfyPublicPort = get("IRONWATCH_NTFY_PUBLIC_PORT", "8089")
	cfg.RunnerDir = get("IRONWATCH_RUNNER_DIR", "/runner")
	if cfg.NtfyToken, err = secret("ntfy_token"); err != nil {
		return Config{}, err
	}
	if cfg.NtfyAppPassword, err = secret("ntfy_app_password"); err != nil {
		return Config{}, err
	}
	if cfg.CollectorToken, err = secret("collector_token"); err != nil {
		return Config{}, err
	}
	if cfg.VictoriaMetricsPassword, err = secret("victoriametrics_password"); err != nil {
		return Config{}, err
	}
	if cfg.VictoriaLogsPassword, err = secret("victorialogs_password"); err != nil {
		return Config{}, err
	}
	if cfg.NtfyURL == "" {
		cfg.NtfyToken, cfg.NtfyAppPassword = "", ""
	}

	for name, raw := range map[string]string{
		"IRONWATCH_VM_URL":        cfg.VictoriaMetricsURL,
		"IRONWATCH_VL_URL":        cfg.VictoriaLogsURL,
		"IRONWATCH_WAZUH_API_URL": cfg.Wazuh.APIURL,
		"IRONWATCH_NTFY_URL":      cfg.NtfyURL,
	} {
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return Config{}, fmt.Errorf("%s: invalid URL %q", name, raw)
		}
	}
	return cfg, nil
}

// UpstreamUser is the basic auth user of VictoriaMetrics and VictoriaLogs (generated passwords
// are in the secrets volume, see package secrets).
const UpstreamUser = "ironwatch"

func IsSupportedLocale(l string) bool {
	for _, s := range SupportedLocales {
		if s == l {
			return true
		}
	}
	return false
}
