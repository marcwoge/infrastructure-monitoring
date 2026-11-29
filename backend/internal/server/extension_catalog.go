// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"ironwatch/internal/alerting"
	"ironwatch/internal/catalog"
)

// catalogSignature is the result of checking the publisher signature of the catalog.
type catalogSignature struct {
	Status string `json:"status"` // catalog.Status*
	// Publisher is the name of the trusted key that signed the catalog (verified).
	Publisher string `json:"publisher,omitempty"`
	// Error explains an invalid signature or why an unsigned catalog is blocked.
	Error string `json:"error,omitempty"`
	// Blocked: nothing may be installed or updated from the catalog (invalid signature, or unsigned while the
	// administrator requires a signature).
	Blocked bool `json:"blocked"`
	// key is the trusted public key that verified the signature.
	key string
}

// signatureURL is the detached signature next to the catalog index ("…/index.json.sig", query kept).
func signatureURL(catalogURL string) (string, error) {
	u, err := url.Parse(catalogURL)
	if err != nil || u.Scheme != "https" {
		return "", errors.New("the catalog URL must use https")
	}
	u.Path += catalog.SignatureSuffix
	u.RawPath = ""
	return u.String(), nil
}

// verifyCatalog checks the signature of a fetched catalog index against the trusted keys.
func verifyCatalog(ctx context.Context, st ExtensionSettings, index []byte) catalogSignature {
	if builtinCatalog(st) {
		return catalogSignature{Status: catalog.StatusBuiltin}
	}
	unsigned := func(reason string) catalogSignature {
		sig := catalogSignature{Status: catalog.StatusUnsigned}
		if st.RequireSignature {
			sig.Blocked, sig.Error = true, reason
		}
		return sig
	}
	if len(st.TrustedKeys) == 0 {
		// nothing to check against: the signature file is not even fetched
		return unsigned("no trusted publisher key is configured for this catalog")
	}
	target, err := signatureURL(st.CatalogURL)
	if err != nil {
		return catalogSignature{Status: catalog.StatusInvalid, Error: err.Error(), Blocked: true}
	}
	data, err := fetch(ctx, target, 64<<10)
	var he httpStatusError
	if errors.As(err, &he) && (he.code == http.StatusNotFound || he.code == http.StatusGone) {
		return unsigned("the catalog is not signed (no " + catalog.SignatureSuffix + " file next to the index)")
	}
	if err != nil {
		// a signature that cannot be loaded is not trusted: an outage of the signature file must not open the door
		return catalogSignature{Status: catalog.StatusInvalid, Error: "the catalog signature could not be loaded: " + err.Error(), Blocked: true}
	}
	key, err := catalog.Verify(index, data, st.TrustedKeys)
	if err != nil {
		return catalogSignature{Status: catalog.StatusInvalid, Error: err.Error(), Blocked: true}
	}
	name := key.Name
	if name == "" {
		name = shortKey(key.PublicKey)
	}
	return catalogSignature{Status: catalog.StatusVerified, Publisher: name, key: key.PublicKey}
}

// shortKey identifies an unnamed key by the start of its base64 text.
func shortKey(k string) string {
	k = strings.TrimPrefix(k, catalog.KeyPrefix)
	if len(k) > 12 {
		k = k[:12] + "…"
	}
	return catalog.KeyPrefix + k
}

// loadedCatalog is one load of the catalog: index entries and signature, or the error.
type loadedCatalog struct {
	settings ExtensionSettings
	entries  []catalogEntry
	sig      catalogSignature
	err      error
	at       time.Time
}

// catalogStateKey stores the state of the update check in the settings table. Every core instance reads it, so
// several instances agree on the available updates (an instance with an older in-memory copy would resolve the
// alert another instance just opened, and both would notify again and again).
const catalogStateKey = "extension_catalog_state"

// catalogState is the result of the last catalog check, shared by all core instances.
type catalogState struct {
	// Key identifies the settings the state belongs to (another catalog or other keys: check again).
	Key string `json:"key"`
	// URL is the catalog the good versions belong to: they survive a change of keys or of "require signature",
	// but not a change of the catalog.
	URL       string    `json:"url"`
	CheckedAt time.Time `json:"checkedAt"`
	// Error: the last check failed or the catalog was blocked (Blocked); the update check then keeps the alerts
	// as they are.
	Error   string `json:"error,omitempty"`
	Blocked bool   `json:"blocked,omitempty"`
	// Versions is the newest version per package of the last good load (neither failed nor blocked).
	GoodAt   time.Time         `json:"goodAt,omitzero"`
	Versions map[string]string `json:"versions,omitempty"`
}

// catalog check intervals (variables for tests)
var (
	// catalogCheckInterval: how old the stored check may be for the update check.
	catalogCheckInterval = time.Hour
	// catalogRetryInterval: how soon a failed or blocked check is retried.
	catalogRetryInterval = 10 * time.Minute
)

// cacheKey identifies the settings a check belongs to.
func cacheKey(st ExtensionSettings) string {
	var b strings.Builder
	b.WriteString(st.CatalogURL)
	if st.RequireSignature {
		b.WriteString("|require")
	}
	for _, k := range st.TrustedKeys {
		b.WriteString("|" + k.PublicKey)
	}
	return b.String()
}

func (s *Server) catalogState(ctx context.Context) catalogState {
	var cs catalogState
	_ = s.opt.Store.GetSetting(ctx, catalogStateKey, &cs) // missing: zero state
	return cs
}

// rememberCatalog stores the result of a load as shared state. A failed or blocked load keeps the versions of
// the last good load.
func (s *Server) rememberCatalog(ctx context.Context, l *loadedCatalog) catalogState {
	key := cacheKey(l.settings)
	cs := s.catalogState(ctx)
	if cs.URL != l.settings.CatalogURL {
		cs = catalogState{URL: l.settings.CatalogURL}
	}
	cs.Key = key
	cs.CheckedAt, cs.Error, cs.Blocked = l.at, "", false
	switch {
	case l.err != nil:
		cs.Error = l.err.Error()
	case l.sig.Blocked:
		cs.Error, cs.Blocked = l.sig.Error, true
	default:
		cs.GoodAt, cs.Versions = l.at, availableVersions(l.entries)
	}
	if err := s.opt.Store.PutSetting(ctx, catalogStateKey, cs, nil); err != nil && s.log != nil {
		s.log.Warn("catalog check not stored", "err", err)
	}
	return cs
}

// updateState returns the shared catalog state for the update check: as stored while it is recent enough,
// otherwise after loading the catalog again.
func (s *Server) updateState(ctx context.Context) catalogState {
	st := s.extensionSettings(ctx)
	cs := s.catalogState(ctx)
	if cs.Key == cacheKey(st) {
		maxAge := catalogCheckInterval
		if cs.Error != "" {
			maxAge = min(maxAge, catalogRetryInterval)
		}
		if time.Since(cs.CheckedAt) < maxAge {
			return cs
		}
	}
	l := s.loadCatalog(ctx)
	return s.rememberCatalog(ctx, l)
}

// ExtensionUpdates lists installed packages with a newer version in the catalog (alert rule "extension update").
// A failed or blocked check uses the versions of the last good check: open alerts stay (no resolve and new
// message once the catalog is back), but one resolves when the package is upgraded otherwise (e.g. by upload).
// Without any good check of this catalog there is nothing to compare.
func (s *Server) ExtensionUpdates(ctx context.Context) ([]alerting.ExtensionUpdate, error) {
	if s.opt.Extensions == nil {
		return nil, nil
	}
	cs := s.updateState(ctx)
	if cs.URL != s.extensionSettings(ctx).CatalogURL || len(cs.Versions) == 0 {
		return nil, nil
	}
	// the installed versions from the database, the same for every instance
	installed, err := s.opt.Store.ListExtensions(ctx)
	if err != nil {
		return nil, err
	}
	var out []alerting.ExtensionUpdate
	for _, i := range installed {
		if v, ok := cs.Versions[i.ID]; ok && catalog.Newer(v, i.Version) {
			out = append(out, alerting.ExtensionUpdate{ID: i.ID, Installed: i.Version, Available: v})
		}
	}
	sort.Slice(out, func(a, b int) bool { return out[a].ID < out[b].ID })
	return out, nil
}

// availableVersions is the newest version per package id of a catalog.
func availableVersions(entries []catalogEntry) map[string]string {
	out := map[string]string{}
	for _, e := range entries {
		if v, ok := out[e.ID]; !ok || catalog.Newer(e.Version, v) {
			out[e.ID] = e.Version
		}
	}
	return out
}

// availableUpdates maps installed package ids to the newer catalog version (for the badge in the settings),
// from the stored check only: the list of installed packages never waits for the catalog. A blocked catalog
// offers no updates.
func (s *Server) availableUpdates(ctx context.Context, st ExtensionSettings) map[string]string {
	cs := s.catalogState(ctx)
	out := map[string]string{}
	if cs.URL != st.CatalogURL || cs.Blocked {
		return out
	}
	for id, v := range cs.Versions {
		if i, ok := s.opt.Extensions.Get(id); ok && catalog.Newer(v, i.Version) {
			out[id] = v
		}
	}
	return out
}

// catalogSerialsKey stores the highest index serial seen per catalog and publisher key (rollback protection).
const catalogSerialsKey = "extension_catalog_serials"

// checkSerial rejects a signed index whose serial is lower than one seen before from the same catalog and
// publisher key (an old, validly signed index served again) and remembers a higher one – atomically, so several
// core instances cannot overwrite each other. If the stored serial cannot be read, the catalog is blocked.
func (s *Server) checkSerial(ctx context.Context, st ExtensionSettings, sig *catalogSignature, publicKey string, serial int64) {
	if sig.Status != catalog.StatusVerified || serial <= 0 {
		return
	}
	seen, err := s.opt.Store.RaiseSettingCounter(ctx, catalogSerialsKey, st.CatalogURL+"|"+publicKey, serial)
	switch {
	case err != nil:
		*sig = catalogSignature{Status: catalog.StatusInvalid, Blocked: true, Error: "the serial of the signed catalog could not be checked: " + err.Error()}
	case serial < seen:
		*sig = catalogSignature{Status: catalog.StatusInvalid, Blocked: true,
			Error: fmt.Sprintf("the signed catalog is older than one seen before (serial %d, seen %d) - possibly an old index served again", serial, seen)}
	}
}
