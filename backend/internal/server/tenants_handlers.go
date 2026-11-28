// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"encoding/hex"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"ironwatch/internal/agentcfg"
	"ironwatch/internal/auth"
	"ironwatch/internal/store"
)

var tenantSlug = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

func (s *Server) listTenants(w http.ResponseWriter, r *http.Request) {
	ts, err := s.opt.Store.ListTenants(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tenants": ts})
}

func validTenantName(w http.ResponseWriter, name string) (string, bool) {
	name = strings.TrimSpace(name)
	if name == "" || utf8.RuneCountInString(name) > 100 {
		fieldError(w, "name", "1-100 characters")
		return "", false
	}
	return name, true
}

func (s *Server) createTenant(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Slug string `json:"slug"`
		Name string `json:"name"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	req.Slug = strings.ToLower(strings.TrimSpace(req.Slug))
	if !tenantSlug.MatchString(req.Slug) {
		fieldError(w, "slug", "1-63 characters: a-z, 0-9, -")
		return
	}
	name, ok := validTenantName(w, req.Name)
	if !ok {
		return
	}
	t, err := s.opt.Store.CreateTenant(r.Context(), req.Slug, name)
	if errors.Is(err, store.ErrConflict) {
		fieldError(w, "slug", "already exists")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "tenant.created", t.Slug, nil)
	writeJSON(w, http.StatusCreated, t)
}

func (s *Server) renameTenant(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	name, ok := validTenantName(w, req.Name)
	if !ok {
		return
	}
	if err := s.opt.Store.RenameTenant(r.Context(), id, name); errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "tenant.renamed", r.PathValue("id"), map[string]any{"name": name})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) deleteTenant(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	err := s.opt.Store.DeleteTenant(r.Context(), id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		apiError(w, http.StatusNotFound, "not_found", "")
	case errors.Is(err, store.ErrInUse):
		apiError(w, http.StatusConflict, "tenant_in_use", "")
	case err != nil:
		s.internalError(w, err)
	default:
		s.audit(r, "tenant.deleted", r.PathValue("id"), nil)
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) listAgentTokens(w http.ResponseWriter, r *http.Request) {
	ts, err := s.opt.Store.ListAgentTokens(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": ts})
}

func (s *Server) createAgentToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID int64  `json:"tenantId"`
		Name     string `json:"name"`
		// Kind: server (default) or collector – a server token cannot fetch site collector configurations.
		Kind string `json:"kind"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Kind == "" {
		req.Kind = agentcfg.TokenServer
	}
	if req.Kind != agentcfg.TokenServer && req.Kind != agentcfg.TokenCollector {
		fieldError(w, "kind", "server or collector")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || utf8.RuneCountInString(name) > 100 {
		fieldError(w, "name", "1-100 characters")
		return
	}
	token, prefix, err := auth.NewAgentToken()
	if err != nil {
		s.internalError(w, err)
		return
	}
	id, err := s.opt.Store.CreateAgentToken(r.Context(), req.TenantID, name, req.Kind, auth.HashToken(token), prefix, currentUser(r).ID)
	if errors.Is(err, store.ErrInUse) { // FK violation: unknown tenant
		fieldError(w, "tenantId", "unknown tenant")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "agent_token.created", prefix, map[string]any{"tenantId": req.TenantID, "name": name, "kind": req.Kind})
	// The token is returned exactly once; only its hash is stored.
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "token": token, "prefix": prefix})
}

func (s *Server) revokeAgentToken(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if err := s.opt.Store.RevokeAgentToken(r.Context(), id); errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	s.tokenMu.Lock()
	clear(s.tokenCache) // revocation takes effect immediately
	s.tokenMu.Unlock()
	s.audit(r, "agent_token.revoked", r.PathValue("id"), nil)
	w.WriteHeader(http.StatusNoContent)
}

// ingestAuth is called by the gateway (Caddy forward_auth) for every agent push.
// On success the tenant slug is returned in a header that the gateway turns into
// a server-side label, so agents cannot write into other tenants.
// The response also carries the credentials of VictoriaMetrics/VictoriaLogs for the gateway.
func (s *Server) ingestAuth(w http.ResponseWriter, r *http.Request) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || !strings.HasPrefix(token, auth.AgentTokenPrefix) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	hash := auth.HashToken(token)
	key := hex.EncodeToString(hash)

	s.tokenMu.Lock()
	c, hit := s.tokenCache[key]
	s.tokenMu.Unlock()
	if !hit || time.Now().After(c.expires) {
		slug, err := s.opt.Store.TenantForAgentToken(r.Context(), hash)
		if errors.Is(err, store.ErrNotFound) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if err != nil {
			s.log.Error("ingest auth lookup failed", "err", err)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		c = cachedTenant{slug: slug, expires: time.Now().Add(tokenCacheTTL)}
		s.tokenMu.Lock()
		s.tokenCache[key] = c
		s.tokenMu.Unlock()
	}
	w.Header().Set(tenantHeader, c.slug)
	// credentials for the engines: the gateway puts them into the forwarded request's Authorization
	// header (Caddy copy_headers), so the gateway itself needs no secrets
	if s.opt.MetricsAuth != "" {
		w.Header().Set("X-Ironwatch-Metrics-Auth", s.opt.MetricsAuth)
	}
	if s.opt.LogsAuth != "" {
		w.Header().Set("X-Ironwatch-Logs-Auth", s.opt.LogsAuth)
	}
	w.WriteHeader(http.StatusOK)
}
