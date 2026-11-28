// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

// Package secrets generates all internal credentials and certificates of the
// stack on first start, so operators never have to set them by hand.
//
// Layout of the secrets volume (one directory per consumer, readable only by it):
//
//	_init/           master copies and the CA key (root only)
//	core/            postgres_password, wazuh_api_password, wazuh_admin_password, wazuh_indexer_password,
//	                 wazuh_enrollment_password, settings_key, ntfy_token, ntfy_app_password,
//	                 victoriametrics_password, victorialogs_password
//	ntfy/            server.yml (users, ACL and publisher token of the bundled ntfy)
//	collector/       token of the central collector (Alloy inside the stack), victoriametrics_password,
//	                 victorialogs_password
//	victoriametrics/ password (basic auth, user "ironwatch"), delete_key (-deleteAuthKey, used by nobody)
//	victorialogs/    password (basic auth, user "ironwatch")
//	alloy/           victoriametrics_password, victorialogs_password (self-monitoring of the stack)
//	postgres/        password
//	wazuh-manager/   indexer_password, api_password, authd_pass, root-ca.pem, filebeat.pem, filebeat.key,
//	                 api.pem, api.key (server certificate of the manager API, signed by the stack CA)
//	wazuh-indexer/   internal_users.yml, readonly_password_hash, root-ca.pem, indexer.pem, indexer.key, admin.pem, admin.key
//	wazuh-dashboard/ indexer_password, dashboard_password, api_password, root-ca.pem, dashboard.pem, dashboard.key
//
// Existing files are never overwritten, so running Init again is safe.
package secrets

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

// Owners are the UIDs the consumer containers run as.
type Owners struct {
	Core      int // distroless nonroot
	Wazuh     int // wazuh-indexer / wazuh-dashboard
	Root      int
	Postgres  int // postgres reads its password file as root before dropping privileges
	SkipChown bool
}

var DefaultOwners = Owners{Core: 65532, Wazuh: 1000, Root: 0, Postgres: 0}

// Init creates missing secrets in dir. It returns the names of newly created files.
func Init(dir string, owners Owners) ([]string, error) {
	in := &initializer{dir: dir, owners: owners}

	pg := in.password("_init/postgres_password")
	indexerAdmin := in.password("_init/wazuh_indexer_admin_password")
	indexerReadonly := in.password("_init/wazuh_indexer_readonly_password")
	dashboardUser := in.password("_init/wazuh_dashboard_password")
	api := in.password("_init/wazuh_api_password")
	enrollment := in.password("_init/wazuh_enrollment_password")
	if in.err != nil {
		return nil, in.err
	}

	in.copy("postgres/password", pg)
	in.copy("core/postgres_password", pg)
	in.copy("core/wazuh_api_password", api)
	in.copy("wazuh-manager/api_password", api)
	// agent enrollment (wazuh-authd): the manager reads authd.pass, the core shows it in the install commands
	in.copy("wazuh-manager/authd_pass", enrollment)
	in.copy("core/wazuh_enrollment_password", enrollment)
	in.copy("core/wazuh_admin_password", indexerAdmin)
	in.copy("wazuh-manager/indexer_password", indexerAdmin)
	in.copy("wazuh-dashboard/indexer_password", indexerAdmin)
	in.copy("wazuh-dashboard/dashboard_password", dashboardUser)
	in.copy("wazuh-dashboard/api_password", api)
	// Read-only indexer user for the core's queries (least privilege, M4): the core authenticates with the
	// plaintext, the indexer provisions the user from the bcrypt hash (entrypoints/indexer.sh).
	in.copy("core/wazuh_indexer_password", indexerReadonly)
	in.bcryptFile("wazuh-indexer/readonly_password_hash", indexerReadonly)
	in.internalUsers(indexerAdmin, dashboardUser)

	// key for encrypting channel credentials in the database
	in.copy("core/settings_key", in.randomHex("_init/settings_key", 32))

	ntfyToken := in.ntfyToken("_init/ntfy_token")
	ntfyApp := in.password("_init/ntfy_app_password")
	in.copy("core/ntfy_token", ntfyToken)
	in.copy("core/ntfy_app_password", ntfyApp)
	in.ntfyConfig(ntfyToken, ntfyApp)

	collectorToken := in.randomHex("_init/collector_token", 32)
	in.copy("core/collector_token", collectorToken)
	in.copy("collector/token", collectorToken)

	// VictoriaMetrics and VictoriaLogs accept requests only with these credentials. The gateway gets
	// them per request from the core (ingest check), so it needs no copy.
	vm := in.password("_init/victoriametrics_password")
	vl := in.password("_init/victorialogs_password")
	for _, d := range []string{"core", "collector", "alloy"} {
		in.copy(d+"/victoriametrics_password", vm)
		in.copy(d+"/victorialogs_password", vl)
	}
	in.copy("victoriametrics/password", vm)
	in.copy("victorialogs/password", vl)
	// deleting series needs this key in addition; nothing in the stack deletes series
	in.copy("victoriametrics/delete_key", in.randomHex("_init/victoriametrics_delete_key", 32))
	if in.err != nil {
		return nil, in.err
	}

	if err := in.certificates(); err != nil {
		return nil, err
	}
	if err := in.permissions(); err != nil {
		return nil, err
	}
	return in.created, nil
}

type initializer struct {
	dir     string
	owners  Owners
	created []string
	err     error
}

func (in *initializer) path(rel string) string { return filepath.Join(in.dir, filepath.FromSlash(rel)) }

// read returns the content of rel, or "" if it does not exist.
func (in *initializer) read(rel string) string {
	b, err := os.ReadFile(in.path(rel))
	if errors.Is(err, fs.ErrNotExist) {
		return ""
	}
	if err != nil && in.err == nil {
		in.err = err
	}
	return strings.TrimSpace(string(b))
}

// write creates rel with content unless it already exists.
func (in *initializer) write(rel string, content []byte) {
	if in.err != nil {
		return
	}
	p := in.path(rel)
	if _, err := os.Stat(p); err == nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		in.err = err
		return
	}
	if err := os.WriteFile(p, content, 0o400); err != nil {
		in.err = err
		return
	}
	in.created = append(in.created, rel)
}

func (in *initializer) password(rel string) string {
	if v := in.read(rel); v != "" {
		return v
	}
	pw, err := GeneratePassword(32)
	if err != nil {
		in.err = err
		return ""
	}
	in.write(rel, []byte(pw))
	return pw
}

func (in *initializer) copy(rel, value string) {
	in.write(rel, []byte(value))
}

// internalUsers renders the OpenSearch security users for the Wazuh indexer.
// Only the two accounts the stack needs exist; the demo users are dropped.
func (in *initializer) internalUsers(adminPW, dashboardPW string) {
	if in.err != nil {
		return
	}
	if _, err := os.Stat(in.path("wazuh-indexer/internal_users.yml")); err == nil {
		return
	}
	adminHash, err := bcrypt.GenerateFromPassword([]byte(adminPW), 12)
	if err != nil {
		in.err = err
		return
	}
	dashHash, err := bcrypt.GenerateFromPassword([]byte(dashboardPW), 12)
	if err != nil {
		in.err = err
		return
	}
	yml := fmt.Sprintf(`# Generated by ironwatch-core init – do not edit.
_meta:
  type: "internalusers"
  config_version: 2

admin:
  hash: "%s"
  reserved: true
  backend_roles:
  - "admin"
  description: "Ironwatch indexer admin"

kibanaserver:
  hash: "%s"
  reserved: true
  description: "Wazuh dashboard server user"
`, adminHash, dashHash)
	in.write("wazuh-indexer/internal_users.yml", []byte(yml))
}

// bcryptFile writes the bcrypt hash of value to rel (cost 12, like internal_users.yml). The indexer uses it
// to create the read-only user via the OpenSearch security API without ever seeing the plaintext.
func (in *initializer) bcryptFile(rel, value string) {
	if in.err != nil {
		return
	}
	if _, err := os.Stat(in.path(rel)); err == nil {
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(value), 12)
	if err != nil {
		in.err = err
		return
	}
	in.write(rel, hash)
}

// permissions hands every consumer directory to its container user.
func (in *initializer) permissions() error {
	if in.owners.SkipChown {
		return nil
	}
	dirs := map[string]int{
		"_init":           in.owners.Root,
		"ntfy":            in.owners.Root,
		"collector":       in.owners.Root,
		"alloy":           in.owners.Root,
		"victoriametrics": in.owners.Root,
		"victorialogs":    in.owners.Root,
		"core":            in.owners.Core,
		"postgres":        in.owners.Postgres,
		"wazuh-manager":   in.owners.Root,
		"wazuh-indexer":   in.owners.Wazuh,
		"wazuh-dashboard": in.owners.Wazuh,
	}
	for d, uid := range dirs {
		root := in.path(d)
		err := filepath.WalkDir(root, func(p string, e fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if err := os.Lchown(p, uid, uid); err != nil {
				return err
			}
			mode := fs.FileMode(0o400)
			if e.IsDir() {
				mode = 0o500
			}
			return os.Chmod(p, mode)
		})
		if err != nil {
			return fmt.Errorf("permissions %s: %w", d, err)
		}
	}
	return os.Chmod(in.dir, 0o755)
}

// Bundled ntfy server: the core publishes, the "app" user subscribes on phones.
const (
	NtfyTopicPrefix = "ironwatch-"
	NtfyAppUser     = "app"
	ntfyPublisher   = "ironwatch-core"
)

func (in *initializer) randomHex(rel string, n int) string {
	if v := in.read(rel); v != "" {
		return v
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		in.err = err
		return ""
	}
	v := hex.EncodeToString(b)
	in.write(rel, []byte(v))
	return v
}

// ntfyToken generates an access token in ntfy's format: "tk_" + 29 lowercase alphanumerics.
func (in *initializer) ntfyToken(rel string) string {
	if v := in.read(rel); v != "" {
		return v
	}
	const set = "abcdefghijklmnopqrstuvwxyz0123456789"
	out := []byte("tk_")
	for i := 0; i < 29; i++ {
		c, err := pick(set)
		if err != nil {
			in.err = err
			return ""
		}
		out = append(out, c)
	}
	in.write(rel, out)
	return string(out)
}

func (in *initializer) ntfyConfig(token, appPassword string) {
	if in.err != nil {
		return
	}
	if _, err := os.Stat(in.path("ntfy/server.yml")); err == nil {
		return
	}
	// the publisher authenticates with its token; its password is random and never used
	pubPW, err := GeneratePassword(32)
	if err != nil {
		in.err = err
		return
	}
	pubHash, err := bcrypt.GenerateFromPassword([]byte(pubPW), 10)
	if err != nil {
		in.err = err
		return
	}
	appHash, err := bcrypt.GenerateFromPassword([]byte(appPassword), 10)
	if err != nil {
		in.err = err
		return
	}
	yml := fmt.Sprintf(`# Generated by ironwatch-core init – do not edit.
listen-http: ":80"
cache-file: "/var/cache/ntfy/cache.db"
auth-file: "/var/lib/ntfy/user.db"
auth-default-access: "deny-all"
enable-signup: false
enable-login: true
auth-users:
  - "%[1]s:%[2]s:user"
  - "%[3]s:%[4]s:user"
auth-access:
  - "%[1]s:%[5]s*:wo"
  - "%[3]s:%[5]s*:ro"
auth-tokens:
  - "%[1]s:%[6]s:Ironwatch core"
`, ntfyPublisher, pubHash, NtfyAppUser, appHash, NtfyTopicPrefix, token)
	in.write("ntfy/server.yml", []byte(yml))
}

const (
	lower   = "abcdefghijkmnopqrstuvwxyz"
	upper   = "ABCDEFGHJKLMNPQRSTUVWXYZ"
	digits  = "23456789"
	symbols = ".-_"
)

// GeneratePassword returns a random password that satisfies the Wazuh API
// policy (upper, lower, digit, symbol) and is safe in YAML, shell and sed.
func GeneratePassword(n int) (string, error) {
	if n < 8 {
		return "", fmt.Errorf("password length must be >= 8")
	}
	all := lower + upper + digits + symbols
	out := make([]byte, n)
	// first character alphanumeric: YAML plain scalars must not start with '-'
	sets := []string{upper, lower, digits, symbols}
	for i := range out {
		set := all
		switch {
		case i == 0:
			set = upper + lower
		case i <= len(sets):
			set = sets[i-1]
		}
		c, err := pick(set)
		if err != nil {
			return "", err
		}
		out[i] = c
	}
	// shuffle all but the first character
	for i := n - 1; i > 1; i-- {
		j, err := rand.Int(rand.Reader, big.NewInt(int64(i)))
		if err != nil {
			return "", err
		}
		k := int(j.Int64()) + 1
		out[i], out[k] = out[k], out[i]
	}
	return string(out), nil
}

func pick(set string) (byte, error) {
	i, err := rand.Int(rand.Reader, big.NewInt(int64(len(set))))
	if err != nil {
		return 0, err
	}
	return set[i.Int64()], nil
}
