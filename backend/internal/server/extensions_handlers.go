// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"ironwatch/internal/catalog"
	"ironwatch/internal/extensions"
	"ironwatch/internal/netguard"
	"ironwatch/internal/store"
	"ironwatch/internal/upstream"
	"ironwatch/internal/version"
)

// ExtensionSettingsKey stores where the extension catalog is published.
const ExtensionSettingsKey = "extensions"

// ExtensionSettings: catalog index (JSON), a page for people to browse and the internal
// targets that packages and notification channels may reach from the core.
type ExtensionSettings struct {
	CatalogURL string `json:"catalogUrl"`
	BrowseURL  string `json:"browseUrl"`
	// AllowedTargets are exceptions from the network guard ("host:port", "host" or a CIDR range),
	// e.g. the vSphere exporter that runs inside the stack.
	AllowedTargets []string `json:"allowedTargets"`
	// TrustedKeys are the publisher keys (Ed25519) accepted for signatures of the catalog (index.json.sig).
	TrustedKeys []catalog.TrustedKey `json:"trustedKeys"`
	// RequireSignature: packages are installed and updated from the catalog only with a valid signature.
	RequireSignature bool `json:"requireSignature"`
}

// DefaultAllowedTargets: the exporter of the bundled package "VMware vSphere" (compose profile vsphere).
var DefaultAllowedTargets = []string{"vsphere-exporter:9752"}

// The default catalog is the extensions folder of the Ironwatch repository at the release tag of this build.
const (
	defaultCatalogBase = "https://raw.githubusercontent.com/marcwoge/infrastructure-monitoring/"
	defaultBrowseBase  = "https://github.com/marcwoge/infrastructure-monitoring/tree/"
)

var releaseVersion = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$`)

// catalogRef is the git ref of the default catalog: the tag of this release ("v0.1.21"), so the catalog
// does not change under a running version; "main" for development builds.
func catalogRef() string {
	if v := version.Get().Version; releaseVersion.MatchString(v) {
		return "v" + v
	}
	return "main"
}

// DefaultExtensionSettings point to the extensions folder of the Ironwatch repository at this release.
func DefaultExtensionSettings() ExtensionSettings {
	ref := catalogRef()
	return ExtensionSettings{
		CatalogURL:     defaultCatalogBase + ref + "/extensions/index.json",
		BrowseURL:      defaultBrowseBase + ref + "/extensions",
		AllowedTargets: append([]string(nil), DefaultAllowedTargets...),
		TrustedKeys:    []catalog.TrustedKey{},
	}
}

// isDefaultCatalog reports whether u is the default catalog (or browse link) of any release or of main.
// Such URLs are not stored: the settings then follow the release tag of the running version after an update.
func isDefaultCatalog(u, base, suffix string) bool {
	ref, ok := strings.CutPrefix(u, base)
	if !ok {
		return false
	}
	ref, ok = strings.CutSuffix(ref, suffix)
	return ok && (ref == "main" || (strings.HasPrefix(ref, "v") && releaseVersion.MatchString(ref[1:])))
}

// LoadNetworkGuard applies the stored allow-list to the network guard (at startup).
func (s *Server) LoadNetworkGuard(ctx context.Context) error {
	if s.opt.NetGuard == nil {
		return nil
	}
	return s.opt.NetGuard.SetAllowed(s.extensionSettings(ctx).AllowedTargets)
}

var instanceNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

func (s *Server) extensionsAvailable(w http.ResponseWriter) bool {
	if s.opt.Extensions == nil {
		apiError(w, http.StatusServiceUnavailable, "unavailable", "")
		return false
	}
	return true
}

// extensionView is an installed package as shown in the settings.
type extensionView struct {
	ID          string    `json:"id"`
	Version     string    `json:"version"`
	Source      string    `json:"source"`
	Enabled     bool      `json:"enabled"`
	InstalledAt time.Time `json:"installedAt"`
	UpdatedAt   time.Time `json:"updatedAt"`
	Error       string    `json:"error,omitempty"`
	// Signature of the catalog when the package was installed from it ("" = uploaded), see catalog.Status*.
	Signature string `json:"signature,omitempty"`
	Publisher string `json:"publisher,omitempty"`
	// AvailableVersion: the catalog offers this newer version.
	AvailableVersion string               `json:"availableVersion,omitempty"`
	Name             extensions.Text      `json:"name"`
	Description      extensions.Text      `json:"description,omitempty"`
	Author           string               `json:"author,omitempty"`
	License          string               `json:"license,omitempty"`
	Homepage         string               `json:"homepage,omitempty"`
	Category         string               `json:"category,omitempty"`
	Icon             string               `json:"icon,omitempty"`
	Class            string               `json:"class,omitempty"`
	Settings         []extensions.Setting `json:"settings"`
	Alerts           []extensionAlertView `json:"alerts"`
	Dashboards       []extensionDashRef   `json:"dashboards"`
	Interval         int                  `json:"intervalSeconds,omitempty"`
	Instances        int                  `json:"instances"`
	SNMP             bool                 `json:"snmp,omitempty"`
	NUT              bool                 `json:"nut,omitempty"`
	Modbus           bool                 `json:"modbus,omitempty"`
	BACnet           bool                 `json:"bacnet,omitempty"`
	MQTT             bool                 `json:"mqtt,omitempty"`
	SyslogRules      int                  `json:"syslogRules,omitempty"`
	// Network: hosts the package contacts and whether it switches off TLS certificate checks.
	Network extensions.Network `json:"network"`
}

type extensionAlertView struct {
	Kind string          `json:"kind"`
	Name extensions.Text `json:"name"`
}

type extensionDashRef struct {
	ID    string          `json:"id"`
	Title extensions.Text `json:"title"`
}

func viewOf(i *extensions.Installed, instances int) extensionView {
	v := extensionView{
		ID: i.ID, Version: i.Version, Source: i.Source, Enabled: i.Enabled, InstalledAt: i.InstalledAt, UpdatedAt: i.UpdatedAt,
		Error: i.Error, Signature: i.Signature, Publisher: i.Publisher, Instances: instances, Settings: []extensions.Setting{}, Alerts: []extensionAlertView{}, Dashboards: []extensionDashRef{},
		Name: extensions.Text{"en": i.ID},
	}
	m := i.Manifest
	v.Network = extensions.NetworkOf(m)
	if m == nil {
		return v
	}
	v.Name, v.Description, v.Author, v.License, v.Homepage, v.Category, v.Icon = m.Name, m.Description, m.Author, m.License, m.Homepage, m.Category, m.Icon
	if d := m.Device; d != nil {
		v.Class, v.Settings, v.Interval = d.Class, d.Settings, int(time.Duration(d.Collect.Interval).Seconds())
		for _, a := range d.Alerts {
			v.Alerts = append(v.Alerts, extensionAlertView{Kind: extensions.RuleKind(m.ID, a.ID), Name: a.Name})
		}
		for _, r := range d.Collect.Requests {
			v.SNMP = v.SNMP || r.Format == "snmp"
			v.NUT = v.NUT || r.Format == "nut"
			v.Modbus = v.Modbus || r.Format == "modbus"
			v.BACnet = v.BACnet || r.Format == "bacnet"
			v.MQTT = v.MQTT || r.Format == "mqtt"
		}
		v.SyslogRules = len(d.Syslog)
	}
	for _, db := range m.Dashboards {
		v.Dashboards = append(v.Dashboards, extensionDashRef{ID: db.ID, Title: db.Title})
	}
	return v
}

func (s *Server) listExtensions(w http.ResponseWriter, r *http.Request) {
	if !s.extensionsAvailable(w) {
		return
	}
	insts, err := s.opt.Store.ListExtensionInstances(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	count := map[string]int{}
	for _, i := range insts {
		count[i.ExtensionID]++
	}
	settings := s.extensionSettings(r.Context())
	updates := s.availableUpdates(r.Context(), settings)
	out := []extensionView{}
	for _, i := range s.opt.Extensions.List() {
		v := viewOf(i, count[i.ID])
		v.AvailableVersion = updates[i.ID]
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, map[string]any{"extensions": out, "settings": settings, "formatVersion": extensions.FormatVersion})
}

// installExtension accepts a manifest (YAML or JSON) as request body.
func (s *Server) installExtension(w http.ResponseWriter, r *http.Request) {
	if !s.extensionsAvailable(w) {
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, extensions.MaxManifestSize+1))
	if err != nil {
		apiError(w, http.StatusBadRequest, "bad_request", "")
		return
	}
	s.installPackage(w, r, data, store.ExtensionRecord{Source: "upload"})
}

// previewExtension checks an uploaded manifest without installing it: the web UI shows the
// result (hosts contacted, TLS checks) for confirmation before the actual upload.
func (s *Server) previewExtension(w http.ResponseWriter, r *http.Request) {
	if !s.extensionsAvailable(w) {
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, extensions.MaxManifestSize+1))
	if err != nil {
		apiError(w, http.StatusBadRequest, "bad_request", "")
		return
	}
	s.previewPackage(w, data, store.ExtensionRecord{Source: "upload"})
}

// packagePreview is a package as it would be installed.
type packagePreview struct {
	extensionView
	// SHA256 of the manifest; installing from the catalog with ?sha256= refuses a package that
	// changed since it was reviewed.
	SHA256          string `json:"sha256"`
	PreviousVersion string `json:"previousVersion,omitempty"`
}

func (s *Server) previewPackage(w http.ResponseWriter, data []byte, origin store.ExtensionRecord) {
	man, ok := parsePackage(w, data)
	if !ok {
		return
	}
	sum := sha256.Sum256(data)
	p := packagePreview{
		extensionView: viewOf(&extensions.Installed{ExtensionRecord: store.ExtensionRecord{ID: man.ID, Version: man.Version, Source: origin.Source,
			Signature: origin.Signature, Publisher: origin.Publisher}, Manifest: man}, 0),
		SHA256: hex.EncodeToString(sum[:]),
	}
	if prev, ok := s.opt.Extensions.Get(man.ID); ok {
		p.PreviousVersion = prev.Version
	}
	writeJSON(w, http.StatusOK, p)
}

// parsePackage parses a manifest and answers validation errors.
func parsePackage(w http.ResponseWriter, data []byte) (*extensions.Manifest, bool) {
	man, err := extensions.Parse(data)
	var ve *extensions.ValidationError
	if errors.As(err, &ve) {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "invalid_extension", "message": ve.Error(), "problems": ve.Problems})
		return nil, false
	}
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "invalid_extension", "message": err.Error(), "problems": []string{err.Error()}})
		return nil, false
	}
	return man, true
}

// installPackage installs a manifest; origin carries source, signature and publisher of the record.
func (s *Server) installPackage(w http.ResponseWriter, r *http.Request, data []byte, origin store.ExtensionRecord) {
	man, ok := parsePackage(w, data)
	if !ok {
		return
	}
	previous, existed := s.opt.Extensions.Get(man.ID)
	rec := origin
	rec.ID, rec.Version, rec.Manifest = man.ID, man.Version, string(data)
	source := rec.Source
	if err := s.opt.Store.SaveExtension(r.Context(), rec, extensions.DefaultRules(man)); err != nil {
		s.internalError(w, err)
		return
	}
	if err := s.opt.Extensions.Reload(r.Context()); err != nil {
		s.internalError(w, err)
		return
	}
	details := map[string]any{"version": man.Version, "source": source}
	if rec.Signature != "" {
		details["signature"] = rec.Signature
	}
	if rec.Publisher != "" {
		details["publisher"] = rec.Publisher
	}
	if existed {
		details["previousVersion"] = previous.Version
	}
	s.audit(r, "extension.installed", man.ID, details)
	inst, _ := s.opt.Extensions.Get(man.ID)
	writeJSON(w, http.StatusOK, viewOf(inst, 0))
}

func (s *Server) updateExtension(w http.ResponseWriter, r *http.Request) {
	if !s.extensionsAvailable(w) {
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	id := r.PathValue("id")
	if err := s.opt.Store.SetExtensionEnabled(r.Context(), id, req.Enabled); errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	if err := s.opt.Extensions.Reload(r.Context()); err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "extension.updated", id, map[string]any{"enabled": req.Enabled})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) deleteExtension(w http.ResponseWriter, r *http.Request) {
	if !s.extensionsAvailable(w) {
		return
	}
	id := r.PathValue("id")
	if err := s.opt.Store.DeleteExtension(r.Context(), id); errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	if err := s.opt.Extensions.Reload(r.Context()); err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "extension.deleted", id, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) downloadExtension(w http.ResponseWriter, r *http.Request) {
	if !s.extensionsAvailable(w) {
		return
	}
	i, ok := s.opt.Extensions.Get(r.PathValue("id"))
	if !ok {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-%s.yaml"`, i.ID, i.Version))
	_, _ = io.WriteString(w, i.ExtensionRecord.Manifest)
}

// ---------- catalog ----------

func (s *Server) extensionSettings(ctx context.Context) ExtensionSettings {
	def := DefaultExtensionSettings()
	st := def
	_ = s.opt.Store.GetSetting(ctx, ExtensionSettingsKey, &st)
	// empty or a default catalog (also main, stored by earlier versions): the catalog of the running release
	if st.CatalogURL == "" || isDefaultCatalog(st.CatalogURL, defaultCatalogBase, "/extensions/index.json") {
		st.CatalogURL = def.CatalogURL
	}
	if st.BrowseURL == "" || isDefaultCatalog(st.BrowseURL, defaultBrowseBase, "/extensions") {
		st.BrowseURL = def.BrowseURL
	}
	return st
}

func (s *Server) putExtensionSettings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ExtensionSettings
		// missing (older clients, partial updates): the stored value is kept
		RequireSignature *bool `json:"requireSignature"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	req := body.ExtensionSettings
	if body.RequireSignature != nil {
		req.RequireSignature = *body.RequireSignature
	} else {
		req.RequireSignature = s.extensionSettings(r.Context()).RequireSignature
	}
	def := DefaultExtensionSettings()
	if strings.TrimSpace(req.CatalogURL) == "" {
		req.CatalogURL = def.CatalogURL
	}
	if strings.TrimSpace(req.BrowseURL) == "" {
		req.BrowseURL = def.BrowseURL
	}
	// the catalog decides which packages get installed: https only
	if u, err := url.Parse(req.CatalogURL); err != nil || u.Scheme != "https" || u.Host == "" {
		fieldError(w, "catalogUrl", "https URL")
		return
	}
	if u, err := url.Parse(req.BrowseURL); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		fieldError(w, "browseUrl", "http(s) URL")
		return
	}
	if req.AllowedTargets == nil {
		// older clients do not send the list: keep the stored one
		req.AllowedTargets = s.extensionSettings(r.Context()).AllowedTargets
	}
	allowed, err := netguard.ValidateAllowed(req.AllowedTargets)
	if err != nil {
		fieldError(w, "allowedTargets", err.Error())
		return
	}
	req.AllowedTargets = allowed
	if req.TrustedKeys == nil {
		// older clients do not send the keys: keep the stored ones
		req.TrustedKeys = s.extensionSettings(r.Context()).TrustedKeys
	}
	keys, err := catalog.ValidateKeys(req.TrustedKeys)
	if err != nil {
		fieldError(w, "trustedKeys", err.Error())
		return
	}
	req.TrustedKeys = keys
	if req.RequireSignature && len(keys) == 0 && !builtinCatalog(req) {
		fieldError(w, "requireSignature", "add a trusted publisher key first")
		return
	}
	stored := req
	if isDefaultCatalog(stored.CatalogURL, defaultCatalogBase, "/extensions/index.json") {
		stored.CatalogURL = "" // follow the release tag of the running version
	}
	if isDefaultCatalog(stored.BrowseURL, defaultBrowseBase, "/extensions") {
		stored.BrowseURL = ""
	}
	uid := currentUser(r).ID
	if err := s.opt.Store.PutSetting(r.Context(), ExtensionSettingsKey, stored, &uid); err != nil {
		s.internalError(w, err)
		return
	}
	if s.opt.NetGuard != nil {
		_ = s.opt.NetGuard.SetAllowed(allowed) // validated above
	}
	names := make([]string, 0, len(keys))
	for _, k := range keys {
		names = append(names, strings.TrimSpace(k.Name+" "+k.PublicKey))
	}
	s.audit(r, "settings.extensions", "", map[string]any{"catalogUrl": req.CatalogURL, "allowedTargets": allowed,
		"trustedKeys": names, "requireSignature": req.RequireSignature})
	writeJSON(w, http.StatusOK, s.extensionSettings(r.Context()))
}

// catalogEntry is one package listed in a catalog index.json.
type catalogEntry struct {
	ID          string          `json:"id"`
	Name        extensions.Text `json:"name"`
	Description extensions.Text `json:"description,omitempty"`
	Version     string          `json:"version"`
	Category    string          `json:"category,omitempty"`
	File        string          `json:"file"`
	// SHA256 of the package file (hex); a package whose checksum is missing or differs is not installed.
	SHA256 string `json:"sha256"`
}

// catalogClient fetches catalog and packages; redirects must stay on https.
var catalogClient = &http.Client{
	Timeout: 15 * time.Second,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" {
			return errors.New("catalog redirects to a non-https address")
		}
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		return nil
	},
}

var catalogSHA256 = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// catalogFile resolves the file of a catalog entry: it must lie on the catalog's own origin (https, same
// host and port), so a catalog cannot send installations to arbitrary servers.
func catalogFile(catalogURL, file string) (string, error) {
	base, err := url.Parse(catalogURL)
	if err != nil || base.Scheme != "https" {
		return "", errors.New("the catalog URL must use https")
	}
	ref, err := url.Parse(file)
	if err != nil || file == "" {
		return "", errors.New("invalid file reference")
	}
	u := base.ResolveReference(ref)
	if u.Scheme != "https" || !strings.EqualFold(u.Host, base.Host) || u.User != nil {
		return "", errors.New("the package file is not on the catalog's server")
	}
	return u.String(), nil
}

// httpStatusError is an answer other than 200 OK.
type httpStatusError struct{ code int }

func (e httpStatusError) Error() string { return fmt.Sprintf("HTTP %d", e.code) }

func fetch(ctx context.Context, target string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	resp, err := catalogClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, httpStatusError{resp.StatusCode}
	}
	return io.ReadAll(io.LimitReader(resp.Body, limit))
}

// builtinCatalog reports whether st uses the default catalog of this release. That one is built into the
// binary (same content as the extensions folder at the release tag), so it works without access to GitHub.
func builtinCatalog(st ExtensionSettings) bool {
	return st.CatalogURL == DefaultExtensionSettings().CatalogURL
}

// catalogPackage loads a package file of the catalog: built in, or from the catalog's own server.
func catalogPackage(ctx context.Context, st ExtensionSettings, name string) ([]byte, error) {
	if builtinCatalog(st) {
		data, ok := catalog.File(name)
		if !ok {
			return nil, fmt.Errorf("%s is not in the built-in catalog", name)
		}
		return data, nil
	}
	file, err := catalogFile(st.CatalogURL, name)
	if err != nil {
		return nil, err
	}
	return fetch(ctx, file, extensions.MaxManifestSize+1)
}

// loadCatalog fetches the catalog index and checks its signature (callers store the result for the update
// check with rememberCatalog).
func (s *Server) loadCatalog(ctx context.Context) *loadedCatalog {
	st := s.extensionSettings(ctx)
	l := &loadedCatalog{settings: st, at: time.Now(), entries: []catalogEntry{}}
	if u, err := url.Parse(st.CatalogURL); err != nil || u.Scheme != "https" {
		// stored before https was required
		l.err = errors.New("the catalog URL must use https - change it under the catalog source")
		return l
	}
	var data []byte
	if builtinCatalog(st) {
		data = catalog.Index()
	} else if data, l.err = fetch(ctx, st.CatalogURL, 1<<20); l.err != nil {
		return l
	}
	var idx struct {
		Extensions []catalogEntry `json:"extensions"`
		// Serial of a signed index: must not go down (rollback protection, see checkSerial)
		Serial int64 `json:"serial"`
	}
	if err := json.Unmarshal(data, &idx); err != nil {
		l.err = fmt.Errorf("catalog is not valid JSON: %w", err)
		return l
	}
	l.sig = verifyCatalog(ctx, st, data)
	s.checkSerial(ctx, st, &l.sig, l.sig.key, idx.Serial)
	if idx.Extensions != nil {
		l.entries = idx.Extensions
	}
	return l
}

func (s *Server) extensionCatalog(w http.ResponseWriter, r *http.Request) {
	l := s.loadCatalog(r.Context())
	s.rememberCatalog(r.Context(), l)
	resp := map[string]any{"settings": l.settings, "extensions": l.entries, "signature": l.sig, "updates": map[string]string{}}
	if l.err != nil {
		resp["error"] = l.err.Error()
		resp["extensions"] = []catalogEntry{}
	} else if s.opt.Extensions != nil {
		resp["updates"] = s.availableUpdates(r.Context(), l.settings)
	}
	writeJSON(w, http.StatusOK, resp)
}

// fetchCatalogPackage downloads the manifest of a catalog entry (answers errors itself). The returned record
// carries source, signature and publisher for the installation.
func (s *Server) fetchCatalogPackage(w http.ResponseWriter, r *http.Request) ([]byte, store.ExtensionRecord, bool) {
	l := s.loadCatalog(r.Context())
	s.rememberCatalog(r.Context(), l)
	origin := store.ExtensionRecord{Source: "catalog", Signature: l.sig.Status, Publisher: l.sig.Publisher}
	if l.err != nil {
		apiError(w, http.StatusBadGateway, "catalog_unavailable", l.err.Error())
		return nil, origin, false
	}
	if l.sig.Blocked {
		// an invalid signature (or a missing one while signatures are required) blocks installs and updates
		code := "signature_invalid"
		if l.sig.Status == catalog.StatusUnsigned {
			code = "signature_required"
		}
		apiError(w, http.StatusForbidden, code, l.sig.Error)
		return nil, origin, false
	}
	id := r.PathValue("id")
	for _, e := range l.entries {
		if e.ID != id {
			continue
		}
		if !catalogSHA256.MatchString(e.SHA256) {
			apiError(w, http.StatusBadGateway, "catalog_unavailable", "the catalog entry has no sha256 checksum")
			return nil, origin, false
		}
		data, err := catalogPackage(r.Context(), l.settings, e.File)
		if err != nil {
			apiError(w, http.StatusBadGateway, "catalog_unavailable", err.Error())
			return nil, origin, false
		}
		sum := sha256.Sum256(data)
		if want, _ := hex.DecodeString(e.SHA256); !bytes.Equal(sum[:], want) {
			apiError(w, http.StatusBadGateway, "catalog_unavailable", "the checksum of the package does not match the catalog")
			return nil, origin, false
		}
		// no downgrade from the catalog: an old (validly signed) index served again must not replace a newer
		// package; an older version can still be uploaded by hand
		if man, err := extensions.Parse(data); err == nil {
			if prev, ok := s.opt.Extensions.Get(man.ID); ok && catalog.Newer(prev.Version, man.Version) {
				apiError(w, http.StatusConflict, "downgrade",
					fmt.Sprintf("version %s in the catalog is older than the installed version %s", man.Version, prev.Version))
				return nil, origin, false
			}
		}
		return data, origin, true
	}
	apiError(w, http.StatusNotFound, "not_found", "")
	return nil, origin, false
}

func (s *Server) previewFromCatalog(w http.ResponseWriter, r *http.Request) {
	if !s.extensionsAvailable(w) {
		return
	}
	if data, origin, ok := s.fetchCatalogPackage(w, r); ok {
		s.previewPackage(w, data, origin)
	}
}

func (s *Server) installFromCatalog(w http.ResponseWriter, r *http.Request) {
	if !s.extensionsAvailable(w) {
		return
	}
	data, origin, ok := s.fetchCatalogPackage(w, r)
	if !ok {
		return
	}
	// the package the administrator reviewed (see previewFromCatalog) must be the one installed
	if want := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("sha256"))); want != "" {
		if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != want {
			apiError(w, http.StatusConflict, "package_changed", "the package in the catalog changed since it was reviewed")
			return
		}
	}
	s.installPackage(w, r, data, origin)
}

// ---------- instances ----------

type instanceRequest struct {
	ID          int64             `json:"id,omitempty"` // only for test of a saved instance
	ExtensionID string            `json:"extensionId"`
	TenantID    int64             `json:"tenantId"`
	Name        string            `json:"name"`
	Site        string            `json:"site"`
	Collector   string            `json:"collector"` // '' = polled by the Ironwatch server
	Settings    map[string]string `json:"settings"`
	Enabled     bool              `json:"enabled"`
}

func (s *Server) listExtensionInstances(w http.ResponseWriter, r *http.Request) {
	list, err := s.opt.Store.ListExtensionInstances(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"instances": list})
}

// buildInstance validates a request against the package's form and splits secrets.
func (s *Server) buildInstance(w http.ResponseWriter, r *http.Request, req instanceRequest, existing *store.ExtensionInstance) (store.ExtensionInstance, *extensions.Manifest, bool) {
	man, ok := s.opt.Extensions.Active(req.ExtensionID)
	if !ok || man.Device == nil {
		fieldError(w, "extensionId", "unknown or disabled extension")
		return store.ExtensionInstance{}, nil, false
	}
	req.Name = strings.TrimSpace(req.Name)
	if !instanceNamePattern.MatchString(req.Name) {
		fieldError(w, "name", "1-63 characters: A-Z a-z 0-9 . _ -")
		return store.ExtensionInstance{}, nil, false
	}
	if req.Site != "" && !instanceNamePattern.MatchString(req.Site) {
		fieldError(w, "site", "A-Z a-z 0-9 . _ -")
		return store.ExtensionInstance{}, nil, false
	}
	tenants, err := s.opt.Store.ListTenants(r.Context())
	if err != nil {
		s.internalError(w, err)
		return store.ExtensionInstance{}, nil, false
	}
	slug := ""
	for _, t := range tenants {
		if t.ID == req.TenantID {
			slug = t.Slug
		}
	}
	if slug == "" {
		fieldError(w, "tenantId", "unknown tenant")
		return store.ExtensionInstance{}, nil, false
	}
	if !s.collectorValid(w, r, req.TenantID, req.Collector) {
		return store.ExtensionInstance{}, nil, false
	}
	inst := store.ExtensionInstance{ExtensionID: man.ID, TenantID: req.TenantID, TenantSlug: slug, Name: req.Name, Site: req.Site,
		Collector: req.Collector, Settings: map[string]string{}, Enabled: req.Enabled}
	secret := map[string]string{}
	stored := map[string]string{}
	if existing != nil {
		if existing.ExtensionID != man.ID {
			// the stored secrets belong to another package: never hand them to this one
			apiError(w, http.StatusBadRequest, "instance_mismatch", "the instance belongs to another extension")
			return store.ExtensionInstance{}, nil, false
		}
		inst.ID = existing.ID
		if len(existing.Secret) > 0 {
			if err := s.opt.Vault.OpenRow(store.TableExtensions, existing.ID, existing.Secret, &stored); err != nil {
				s.internalError(w, err)
				return store.ExtensionInstance{}, nil, false
			}
		}
	}
	var kept []string // password fields left empty: the stored value is used
	// values that decide which fields apply (ShowIf); defaults count when nothing is entered
	visible := map[string]string{}
	for _, f := range man.Device.Settings {
		if visible[f.Key] = strings.TrimSpace(req.Settings[f.Key]); visible[f.Key] == "" {
			visible[f.Key] = f.Default
		}
	}
	for _, f := range man.Device.Settings {
		v := strings.TrimSpace(req.Settings[f.Key])
		if f.Type == "password" {
			v = req.Settings[f.Key] // keep spaces in passwords
			if v == "" && stored[f.Key] != "" {
				v = stored[f.Key]
				if f.Visible(visible) { // the error points at a field the form shows
					kept = append([]string{f.Key}, kept...)
				} else {
					kept = append(kept, f.Key)
				}
			}
		}
		if v == "" && f.Default != "" && f.Type != "password" {
			v = f.Default
		}
		switch {
		case f.Required && v == "" && f.Visible(visible):
			fieldError(w, "settings."+f.Key, "required")
			return store.ExtensionInstance{}, nil, false
		case f.Type == "number" && v != "":
			if _, err := strconv.ParseFloat(v, 64); err != nil {
				fieldError(w, "settings."+f.Key, "number")
				return store.ExtensionInstance{}, nil, false
			}
		case f.Type == "bool" && v != "" && v != "true" && v != "false":
			fieldError(w, "settings."+f.Key, "true or false")
			return store.ExtensionInstance{}, nil, false
		case f.Type == "select" && v != "" && !contains(f.Options, v):
			fieldError(w, "settings."+f.Key, "one of the options")
			return store.ExtensionInstance{}, nil, false
		case len(v) > 1000:
			fieldError(w, "settings."+f.Key, "max 1000 characters")
			return store.ExtensionInstance{}, nil, false
		}
		if f.Type == "password" {
			if v != "" {
				secret[f.Key] = v
			}
		} else {
			inst.Settings[f.Key] = v
		}
	}
	if existing != nil && len(kept) > 0 && instanceRetargeted(man, *existing, inst) {
		secretRequired(w, "settings."+kept[0])
		return store.ExtensionInstance{}, nil, false
	}
	if len(secret) > 0 {
		// Secret serves the test (same ID as for opening); the save seals for the final row ID
		sealed, err := s.opt.Vault.SealRow(store.TableExtensions, inst.ID, secret)
		if err != nil {
			s.internalError(w, err)
			return store.ExtensionInstance{}, nil, false
		}
		inst.Secret = sealed
		raw, _ := json.Marshal(secret)
		inst.SealSecret = s.sealFor(store.TableExtensions, raw)
	}
	return inst, man, true
}

// instanceRetargeted reports whether an instance now sends its secrets elsewhere: another
// tenant or collector, or a changed setting used in request URLs, SNMP targets or the TLS check.
func instanceRetargeted(man *extensions.Manifest, old, inst store.ExtensionInstance) bool {
	if old.TenantID != inst.TenantID || old.Collector != inst.Collector {
		return true
	}
	for k := range man.Device.DestinationSettings() {
		if strings.TrimSpace(old.Settings[k]) != strings.TrimSpace(inst.Settings[k]) {
			return true
		}
	}
	return false
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func (s *Server) saveExtensionInstance(w http.ResponseWriter, r *http.Request) {
	if !s.extensionsAvailable(w) {
		return
	}
	var req instanceRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	var existing *store.ExtensionInstance
	if r.PathValue("id") != "" {
		id, ok := pathID(w, r)
		if !ok {
			return
		}
		e, err := s.opt.Store.ExtensionInstanceByID(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			apiError(w, http.StatusNotFound, "not_found", "")
			return
		} else if err != nil {
			s.internalError(w, err)
			return
		}
		existing = &e
	}
	inst, _, ok := s.buildInstance(w, r, req, existing)
	if !ok {
		return
	}
	id, err := s.opt.Store.SaveExtensionInstance(r.Context(), inst)
	if errors.Is(err, store.ErrConflict) {
		fieldError(w, "name", "already exists in this tenant")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	if !inst.Enabled || inst.Collector != "" {
		// no longer polled here: end long-lived connections (MQTT) of the instance at once
		extensions.ReleaseInstance(id)
	}
	if existing != nil && (existing.Name != inst.Name || existing.TenantSlug != inst.TenantSlug) {
		// renamed or moved: the system under the old name gets no data any more
		s.retireInstanceHost(r.Context(), existing.TenantSlug, existing.Name)
	}
	s.audit(r, "extension.instance.saved", inst.ExtensionID+"/"+inst.TenantSlug+"/"+inst.Name, map[string]any{"enabled": inst.Enabled})
	writeJSON(w, http.StatusOK, map[string]any{"id": id})
}

func (s *Server) deleteExtensionInstance(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	inst, err := s.opt.Store.ExtensionInstanceByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	if err := s.opt.Store.DeleteExtensionInstance(r.Context(), id); err != nil {
		s.internalError(w, err)
		return
	}
	extensions.ReleaseInstance(id)
	s.retireInstanceHost(r.Context(), inst.TenantSlug, inst.Name)
	s.audit(r, "extension.instance.deleted", inst.ExtensionID+"/"+inst.TenantSlug+"/"+inst.Name, nil)
	w.WriteHeader(http.StatusNoContent)
}

// testExtensionInstance polls once with the submitted (unsaved) form and returns what was found.
func (s *Server) testExtensionInstance(w http.ResponseWriter, r *http.Request) {
	if !s.extensionsAvailable(w) {
		return
	}
	var req instanceRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	var existing *store.ExtensionInstance
	if req.ID > 0 {
		// the stored secrets are only used for the same extension; another tenant, collector or
		// target needs them entered again (buildInstance)
		e, err := s.opt.Store.ExtensionInstanceByID(r.Context(), req.ID)
		if errors.Is(err, store.ErrNotFound) {
			apiError(w, http.StatusNotFound, "not_found", "")
			return
		} else if err != nil {
			s.internalError(w, err)
			return
		}
		existing = &e
	}
	if req.Name == "" {
		req.Name = "test"
	}
	inst, man, ok := s.buildInstance(w, r, req, existing)
	if !ok {
		return
	}
	var res extensions.Result
	var err error
	if inst.Collector != "" {
		// run the test where the device is reachable: on the assigned site collector
		res, err = s.opt.Extensions.TestRemote(r.Context(), man, inst)
		if err != nil {
			apiError(w, http.StatusGatewayTimeout, "collector_timeout", err.Error())
			return
		}
	} else if res, err = s.opt.Extensions.Test(extensions.WithTest(r.Context()), man, inst); err != nil {
		s.internalError(w, err)
		return
	}
	sort.Slice(res.Samples, func(a, b int) bool { return res.Samples[a].Name < res.Samples[b].Name })
	writeJSON(w, http.StatusOK, map[string]any{
		"up": res.Up, "requests": res.Requests, "samples": res.Samples, "durationMs": res.Duration.Milliseconds(),
	})
}

// ---------- views for all users ----------

// extensionViews lists what enabled packages add to the UI: dashboards and alert names.
func (s *Server) extensionViews(w http.ResponseWriter, _ *http.Request) {
	type ext struct {
		ID         string             `json:"id"`
		Name       extensions.Text    `json:"name"`
		Icon       string             `json:"icon,omitempty"`
		Dashboards []extensionDashRef `json:"dashboards"`
	}
	out := []ext{}
	rules := map[string]extensions.Text{}
	if s.opt.Extensions != nil {
		for _, i := range s.opt.Extensions.List() {
			if !i.Enabled || i.Manifest == nil {
				continue
			}
			v := viewOf(i, 0)
			out = append(out, ext{ID: i.ID, Name: v.Name, Icon: v.Icon, Dashboards: v.Dashboards})
			for _, a := range v.Alerts {
				rules[a.Kind] = a.Name
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"extensions": out, "ruleNames": rules})
}

// panelData is the evaluated content of one dashboard panel.
type panelData struct {
	Title   extensions.Text     `json:"title"`
	Type    string              `json:"type"`
	Unit    string              `json:"unit,omitempty"`
	Width   int                 `json:"width"`
	Series  []chartSeriesTitled `json:"series,omitempty"`
	Value   *float64            `json:"value,omitempty"`
	Columns []extensions.Column `json:"columns,omitempty"`
	Rows    []map[string]string `json:"rows,omitempty"`
	Error   string              `json:"error,omitempty"`
}

type chartSeriesTitled struct {
	Name   extensions.Text `json:"name"`
	Values []*float64      `json:"values"`
}

func withWindowVar(q string, g grid) string { return strings.ReplaceAll(q, "$window", g.window()) }

// evalSeries runs chart series queries; "label" splits one query into one line per label value.
func (s *Server) evalSeries(ctx context.Context, defs []extensions.ChartSeries, g grid, filter string) ([]chartSeriesTitled, error) {
	var out []chartSeriesTitled
	for _, d := range defs {
		res, err := s.opt.Data.QueryRange(ctx, withWindowVar(d.Query, g), g.start, g.end(), g.step, filter)
		if err != nil {
			return out, err
		}
		// one line per host across several tenants: the same host name may exist in each, name the tenant too
		tenants := map[string]bool{}
		for _, ser := range res {
			tenants[ser.Labels["tenant"]] = true
		}
		for _, ser := range res {
			name := d.Name
			if d.Label != "" {
				v := ser.Labels[d.Label]
				if d.Label == "host" && len(tenants) > 1 && ser.Labels["tenant"] != "" {
					v += " (" + ser.Labels["tenant"] + ")"
				}
				name = extensions.Text{"en": v}
			}
			out = append(out, chartSeriesTitled{Name: name, Values: g.align(ser)})
		}
	}
	return out, nil
}

func (s *Server) extensionDashboard(w http.ResponseWriter, r *http.Request) {
	if !s.dataAvailable(w) || !s.extensionsAvailable(w) {
		return
	}
	man, ok := s.opt.Extensions.Active(r.PathValue("id"))
	if !ok {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	var dash *extensions.Dashboard
	for i := range man.Dashboards {
		if man.Dashboards[i].ID == r.PathValue("dash") {
			dash = &man.Dashboards[i]
		}
	}
	if dash == nil {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	tr := parseRange(r, "24h")
	g := newGrid(tr, time.Now())
	panels := s.evalPanels(r.Context(), dash.Panels, g, scopeFilter(requestScope(r)))
	writeJSON(w, http.StatusOK, map[string]any{
		"id": dash.ID, "title": dash.Title, "extension": man.ID, "range": tr.name,
		"step": int64(g.step.Seconds()), "times": g.times(), "panels": panels,
	})
}

// evalPanels evaluates dashboard panels (of a package or a user's dashboard) concurrently. filter restricts every
// series selector of every query (extra_filters): the tenants of the user looking at the dashboard.
func (s *Server) evalPanels(ctx context.Context, defs []extensions.Panel, g grid, filter string) []panelData {
	panels := make([]panelData, len(defs))
	var wg sync.WaitGroup
	for i, p := range defs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pd := panelData{Title: p.Title, Type: p.Type, Unit: p.Unit, Width: max(1, min(p.Width, 2)), Columns: p.Columns}
			switch p.Type {
			case "chart":
				ser, err := s.evalSeries(ctx, p.Series, g, filter)
				pd.Series = ser
				if err != nil {
					pd.Error = err.Error()
				}
			case "stat":
				res, err := s.opt.Data.QueryFiltered(ctx, withWindowVar(p.Query, g), filter)
				if err != nil {
					pd.Error = err.Error()
				} else if len(res) > 0 {
					v := round2(res[0].Value)
					pd.Value = &v
				}
			case "table":
				res, err := s.opt.Data.QueryFiltered(ctx, withWindowVar(p.Query, g), filter)
				if err != nil {
					pd.Error = err.Error()
				}
				pd.Rows = tableRows(res)
			}
			panels[i] = pd
		}()
	}
	wg.Wait()
	return panels
}

func tableRows(samples []upstream.Sample) []map[string]string {
	rows := make([]map[string]string, 0, len(samples))
	for _, smp := range samples {
		row := map[string]string{"value": strconv.FormatFloat(round2(smp.Value), 'f', -1, 64)}
		for k, v := range smp.Labels {
			row[k] = v
		}
		rows = append(rows, row)
	}
	sort.Slice(rows, func(a, b int) bool { return rows[a]["tenant"]+rows[a]["host"] < rows[b]["tenant"]+rows[b]["host"] })
	if len(rows) > 500 {
		rows = rows[:500]
	}
	return rows
}

// ---------- detail page contribution ----------

type extensionFact struct {
	Label extensions.Text `json:"label"`
	Value any             `json:"value"`
	Unit  string          `json:"unit,omitempty"`
}

type extensionDetail struct {
	ID       string           `json:"id"`
	Name     extensions.Text  `json:"name"`
	Instance int64            `json:"instanceId"`
	LastRun  *time.Time       `json:"lastRunAt"`
	LastUp   *bool            `json:"lastUp"`
	LastErr  *string          `json:"lastError"`
	Facts    []extensionFact  `json:"facts"`
	Charts   []extensionChart `json:"charts"`
}

type extensionChart struct {
	ID     string              `json:"id"`
	Title  extensions.Text     `json:"title"`
	Unit   string              `json:"unit"`
	Series []chartSeriesTitled `json:"series"`
}

// hostExtension evaluates the views of the extension behind a host, if any.
func (s *Server) hostExtension(ctx context.Context, h store.HostRecord, g grid) *extensionDetail {
	if s.opt.Extensions == nil || (h.OS != "network" && h.OS != "service") {
		return nil
	}
	inst, err := s.opt.Store.ExtensionInstanceByHost(ctx, h.Tenant, h.Host)
	if err != nil {
		return nil
	}
	man, ok := s.opt.Extensions.Active(inst.ExtensionID)
	if !ok || man.Device == nil {
		return nil
	}
	filter := labelFilter("tenant", h.Tenant, "host", h.Host)
	d := &extensionDetail{ID: man.ID, Name: man.Name, Instance: inst.ID, LastRun: inst.LastRunAt, LastUp: inst.LastUp, LastErr: inst.LastError,
		Facts: []extensionFact{}, Charts: []extensionChart{}}
	var mu sync.Mutex
	var wg sync.WaitGroup
	facts := make([]*extensionFact, len(man.Device.Views.Facts))
	for i, f := range man.Device.Views.Facts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := s.opt.Data.QueryFiltered(ctx, withWindowVar(f.Query, g), filter)
			if err != nil || len(res) == 0 {
				return
			}
			fact := &extensionFact{Label: f.Label, Unit: f.Unit}
			if f.Field != "" {
				fact.Value = res[0].Labels[f.Field]
			} else {
				fact.Value = round2(res[0].Value)
			}
			facts[i] = fact
		}()
	}
	charts := make([]*extensionChart, len(man.Device.Views.Charts))
	for i, c := range man.Device.Views.Charts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ser, err := s.evalSeries(ctx, c.Series, g, filter)
			if err != nil || len(ser) == 0 {
				return
			}
			mu.Lock()
			charts[i] = &extensionChart{ID: c.ID, Title: c.Title, Unit: c.Unit, Series: ser}
			mu.Unlock()
		}()
	}
	wg.Wait()
	for _, f := range facts {
		if f != nil {
			d.Facts = append(d.Facts, *f)
		}
	}
	for _, c := range charts {
		if c != nil {
			d.Charts = append(d.Charts, *c)
		}
	}
	return d
}
