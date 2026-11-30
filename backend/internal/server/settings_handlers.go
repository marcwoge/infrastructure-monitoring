// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"ironwatch/internal/branding"
	"ironwatch/internal/config"
	"ironwatch/internal/store"
)

const integrationsKey = "integrations"

type wazuhSettings struct {
	Enabled      bool   `json:"enabled"`
	DashboardURL string `json:"dashboardUrl"`
}

// threatIntelSettings: daily download of CISA KEV and FIRST EPSS to prioritise vulnerabilities.
type threatIntelSettings struct {
	Enabled bool `json:"enabled"`
	// Firmware: match the device firmware inventory against the NVD (sends product names, nil = on).
	Firmware *bool `json:"firmware,omitempty"`
}

// firmwareOn reports whether firmware matching is switched on (default on).
func (t threatIntelSettings) firmwareOn() bool { return t.Firmware == nil || *t.Firmware }

type integrationSettings struct {
	Wazuh       wazuhSettings       `json:"wazuh"`
	ThreatIntel threatIntelSettings `json:"threatIntel"`
}

func defaultIntegrations() integrationSettings {
	return integrationSettings{Wazuh: wazuhSettings{Enabled: true}, ThreatIntel: threatIntelSettings{Enabled: true}}
}

func (s *Server) loadBrandingSettings(ctx context.Context) (branding.Settings, error) {
	var bs branding.Settings
	if err := s.opt.Store.GetSetting(ctx, branding.SettingsKey, &bs); err != nil && !errors.Is(err, store.ErrNotFound) {
		return bs, err
	}
	return bs, nil
}

func (s *Server) getBranding(w http.ResponseWriter, r *http.Request) {
	bs, err := s.loadBrandingSettings(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	assets, err := s.opt.Store.AssetNames(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, branding.Effective(bs, assets))
}

func (s *Server) getBrandingAsset(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("asset")
	if !branding.IsAsset(name) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	a, err := s.opt.Store.GetAsset(r.Context(), name)
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	h := w.Header()
	h.Set("Content-Type", a.ContentType)
	h.Set("Content-Length", strconv.Itoa(len(a.Data)))
	h.Set("X-Content-Type-Options", "nosniff")
	// Uploaded SVGs may contain scripts; they must never run when opened directly.
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
	h.Set("Cache-Control", "public, max-age=86400") // URLs carry ?v=<updated> for cache busting
	h.Set("Last-Modified", a.UpdatedAt.UTC().Format(http.TimeFormat))
	_, _ = w.Write(a.Data)
}

func (s *Server) getBrandingSettings(w http.ResponseWriter, r *http.Request) {
	bs, err := s.loadBrandingSettings(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	assets, err := s.opt.Store.AssetNames(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	uploaded := map[string]bool{}
	for _, n := range []string{branding.AssetLogo, branding.AssetLogoDark, branding.AssetFavicon} {
		_, uploaded[n] = assets[n]
	}
	writeJSON(w, http.StatusOK, map[string]any{"settings": bs, "assets": uploaded, "defaults": branding.Default()})
}

func (s *Server) putBrandingSettings(w http.ResponseWriter, r *http.Request) {
	var bs branding.Settings
	if !decodeJSON(w, r, &bs) {
		return
	}
	bs.ProductName = strings.TrimSpace(bs.ProductName)
	bs.CompanyName = strings.TrimSpace(bs.CompanyName)
	if err := bs.Validate(config.IsSupportedLocale); err != nil {
		var fe *branding.FieldError
		if errors.As(err, &fe) {
			fieldError(w, fe.Field, fe.Message)
			return
		}
		s.internalError(w, err)
		return
	}
	uid := currentUser(r).ID
	if err := s.opt.Store.PutSetting(r.Context(), branding.SettingsKey, bs, &uid); err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "settings.branding_updated", "", map[string]any{"productName": bs.ProductName})
	s.getBranding(w, r)
}

func (s *Server) putBrandingAsset(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("asset")
	if !branding.IsAsset(name) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, branding.MaxAssetSize+1))
	if err != nil {
		apiError(w, http.StatusBadRequest, "bad_request", "")
		return
	}
	ct, err := branding.DetectImage(name, data)
	if err != nil {
		fieldError(w, name, err.Error())
		return
	}
	if err := s.opt.Store.PutAsset(r.Context(), name, ct, data); err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "settings.branding_asset_uploaded", name, map[string]any{"contentType": ct, "bytes": len(data)})
	s.getBranding(w, r)
}

func (s *Server) deleteBrandingAsset(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("asset")
	if !branding.IsAsset(name) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	if err := s.opt.Store.DeleteAsset(r.Context(), name); err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "settings.branding_asset_deleted", name, nil)
	s.getBranding(w, r)
}

// LoadIntegrations applies stored integration settings at startup.
func (s *Server) LoadIntegrations(ctx context.Context) error {
	is, err := s.loadIntegrations(ctx)
	if err != nil {
		return err
	}
	s.opt.Engines.SetWazuhEnabled(is.Wazuh.Enabled)
	if s.opt.ThreatIntel != nil {
		s.opt.ThreatIntel.SetEnabled(is.ThreatIntel.Enabled)
	}
	s.opt.Firmware.SetEnabled(is.ThreatIntel.firmwareOn())
	return nil
}

func (s *Server) loadIntegrations(ctx context.Context) (integrationSettings, error) {
	is := defaultIntegrations()
	if err := s.opt.Store.GetSetting(ctx, integrationsKey, &is); err != nil && !errors.Is(err, store.ErrNotFound) {
		return is, err
	}
	return is, nil
}

func (s *Server) getIntegrations(w http.ResponseWriter, r *http.Request) {
	is, err := s.loadIntegrations(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"settings":                     is,
		"wazuhCredentialsKnown":        s.opt.WazuhAdminPassword != "",
		"wazuhEnrollmentPasswordKnown": s.opt.WazuhEnrollmentPassword != "",
		"threatIntel":                  s.opt.ThreatIntel.Status(),
		"firmware":                     s.opt.Firmware.Status(),
	})
}

func (s *Server) putIntegrations(w http.ResponseWriter, r *http.Request) {
	var is integrationSettings
	if !decodeJSON(w, r, &is) {
		return
	}
	is.Wazuh.DashboardURL = strings.TrimSpace(is.Wazuh.DashboardURL)
	if u := is.Wazuh.DashboardURL; u != "" {
		p, err := url.Parse(u)
		if err != nil || (p.Scheme != "https" && p.Scheme != "http") || p.Host == "" {
			fieldError(w, "wazuh.dashboardUrl", "must be an absolute http(s) URL")
			return
		}
	}
	uid := currentUser(r).ID
	if err := s.opt.Store.PutSetting(r.Context(), integrationsKey, is, &uid); err != nil {
		s.internalError(w, err)
		return
	}
	s.opt.Engines.SetWazuhEnabled(is.Wazuh.Enabled)
	if s.opt.ThreatIntel != nil {
		was := s.opt.ThreatIntel.Status().Enabled
		s.opt.ThreatIntel.SetEnabled(is.ThreatIntel.Enabled)
		if is.ThreatIntel.Enabled && !was && s.opt.RefreshThreatIntel != nil {
			go s.opt.RefreshThreatIntel()
		}
	}
	s.opt.Firmware.SetEnabled(is.ThreatIntel.firmwareOn())
	s.audit(r, "settings.integrations_updated", "", map[string]any{"wazuhEnabled": is.Wazuh.Enabled, "threatIntel": is.ThreatIntel.Enabled,
		"firmwareMatching": is.ThreatIntel.firmwareOn()})
	writeJSON(w, http.StatusOK, map[string]any{"settings": is, "wazuhCredentialsKnown": s.opt.WazuhAdminPassword != "",
		"wazuhEnrollmentPasswordKnown": s.opt.WazuhEnrollmentPassword != "", "threatIntel": s.opt.ThreatIntel.Status(),
		"firmware": s.opt.Firmware.Status()})
}

// revealWazuhCredentials shows the generated Wazuh dashboard login. Every reveal is audited.
func (s *Server) revealWazuhCredentials(w http.ResponseWriter, r *http.Request) {
	if s.opt.WazuhAdminPassword == "" {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	s.audit(r, "settings.wazuh_credentials_revealed", "", nil)
	writeJSON(w, http.StatusOK, map[string]string{"username": "admin", "password": s.opt.WazuhAdminPassword})
}

func (s *Server) listAudit(w http.ResponseWriter, r *http.Request) {
	limit := auditPageLimit
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 && v < auditPageLimit {
		limit = v
	}
	entries, err := s.opt.Store.ListAudit(r.Context(), limit)
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}
