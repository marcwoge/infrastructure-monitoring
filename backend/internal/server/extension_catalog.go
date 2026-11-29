// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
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
	return catalogSignature{Status: catalog.StatusVerified, Publisher: name}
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

// catalogCache keeps the last load for the update check, so the alert engine (every 30 s) does not fetch the
// catalog each time. good is the last load without error: a catalog that is unreachable for a while keeps the
// update alerts as they are instead of resolving and re-notifying them.
type catalogCache struct {
	mu   sync.Mutex
	last *loadedCatalog
	good *loadedCatalog
}

// catalog check intervals (variables for tests)
var (
	// catalogCheckInterval: how old the cached catalog may be for the update check.
	catalogCheckInterval = time.Hour
	// catalogRetryInterval: how soon a failed load is retried.
	catalogRetryInterval = 10 * time.Minute
)

// cacheKey identifies the settings a cached load belongs to (another catalog or other keys: load again).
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

// remember stores a load in the cache.
func (c *catalogCache) remember(l *loadedCatalog) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.last = l
	if l.err == nil {
		c.good = l
	}
}

// cachedCatalog returns the catalog for the update check: from the cache while it is recent enough, otherwise
// loaded again. After a failed load the last good load of the same settings is used.
func (s *Server) cachedCatalog(ctx context.Context) *loadedCatalog {
	st := s.extensionSettings(ctx)
	key := cacheKey(st)
	now := time.Now()
	s.catalog.mu.Lock()
	last, good := s.catalog.last, s.catalog.good
	s.catalog.mu.Unlock()
	if last != nil && cacheKey(last.settings) == key {
		maxAge := catalogCheckInterval
		if last.err != nil {
			maxAge = min(maxAge, catalogRetryInterval)
		}
		if now.Sub(last.at) < maxAge {
			if last.err != nil && good != nil && cacheKey(good.settings) == key {
				return good
			}
			return last
		}
	}
	l := s.loadCatalog(ctx)
	if l.err != nil && good != nil && cacheKey(good.settings) == key {
		return good
	}
	return l
}

// ExtensionUpdates lists installed packages with a newer version in the catalog (alert rule "extension update").
// A catalog that is blocked (invalid signature, unsigned although required) offers no updates.
func (s *Server) ExtensionUpdates(ctx context.Context) ([]alerting.ExtensionUpdate, error) {
	if s.opt.Extensions == nil {
		return nil, nil
	}
	l := s.cachedCatalog(ctx)
	if l.err != nil {
		return nil, l.err
	}
	if l.sig.Blocked {
		return nil, nil
	}
	avail := availableVersions(l.entries)
	var out []alerting.ExtensionUpdate
	for _, i := range s.opt.Extensions.List() {
		if v, ok := avail[i.ID]; ok && catalog.Newer(v, i.Version) {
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
// from the cached catalog only: the list of installed packages never waits for the catalog.
func (s *Server) availableUpdates(st ExtensionSettings) map[string]string {
	s.catalog.mu.Lock()
	l := s.catalog.good
	s.catalog.mu.Unlock()
	out := map[string]string{}
	if l == nil || l.sig.Blocked || cacheKey(l.settings) != cacheKey(st) {
		return out
	}
	for id, v := range availableVersions(l.entries) {
		if i, ok := s.opt.Extensions.Get(id); ok && catalog.Newer(v, i.Version) {
			out[id] = v
		}
	}
	return out
}
