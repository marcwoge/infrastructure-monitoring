// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"

	"ironwatch/internal/agentcfg"
	"ironwatch/internal/store"
)

// serviceNames name the profiles created by one-click monitoring.
var serviceNames = map[string]string{
	"docker": "Docker", "postgres": "PostgreSQL", "mysql": "MySQL/MariaDB", "redis": "Redis", "mongodb": "MongoDB", "mssql": "SQL Server", "iis": "IIS",
	"nginx": "nginx", "apache": "Apache", "httpd": "Apache httpd", "haproxy": "HAProxy", "traefik": "Traefik", "caddy": "Caddy",
	"disks": "Disk/RAID health", "adds": "Active Directory", "windns": "DNS server", "windhcp": "DHCP server", "hyperv": "Hyper-V",
}

// suggestionsFor adds to every agent the detected services that no profile covers yet.
func (s *Server) suggestionsFor(r *http.Request, agents []store.Agent) (map[int64][]agentcfg.Suggestion, error) {
	profiles, err := s.opt.Store.ListProfiles(r.Context())
	if err != nil {
		return nil, err
	}
	tenants, err := s.opt.Store.ListTenants(r.Context())
	if err != nil {
		return nil, err
	}
	slugs := map[int64]string{}
	for _, t := range tenants {
		slugs[t.ID] = t.Slug
	}
	out := map[int64][]agentcfg.Suggestion{}
	for _, a := range agents {
		if a.Kind == agentcfg.KindServer && len(a.Discovered) > 0 {
			out[a.ID] = agentcfg.Suggestions(a, agentcfg.CoveredModules(profiles, slugs, a))
		}
	}
	return out, nil
}

// monitorService turns a detected service into monitoring with one click: Docker, IIS and log files go into one
// profile per tenant and service ("Auto: Docker (acme)") that lists the systems; a database gets a profile of its own
// per system, because its connection belongs to that system.
func (s *Server) monitorService(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req struct {
		Service string `json:"service"`
		DSN     string `json:"dsn"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	a, err := s.opt.Store.AgentByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	svc, known := agentcfg.LookupService(req.Service)
	switch {
	case a.Kind != agentcfg.KindServer:
		fieldError(w, "service", "only servers have services")
		return
	case !known || (svc.OS != "" && svc.OS != a.OS):
		fieldError(w, "service", "unknown service")
		return
	case svc.Key == "docker" && !slices.Contains(a.Discovered, agentcfg.FlagDockerAccess):
		apiError(w, http.StatusConflict, "docker_access", "run the install command with IRONWATCH_DOCKER=1 on the server first")
		return
	}
	dsn := strings.TrimSpace(req.DSN)
	if agentcfg.NeedsSecret(svc.Module) {
		if dsn == "" && a.OS == "linux" {
			dsn = svc.DefaultDSN
		}
		if dsn == "" || len(dsn) > 500 {
			fieldError(w, "dsn", "connection string required")
			return
		}
		if err := agentcfg.ValidateDSN(svc.Module, dsn); err != nil {
			fieldError(w, "dsn", err.Error())
			return
		}
	}

	tenantID, err := s.tenantID(r, a.Tenant)
	if err != nil {
		s.internalError(w, err)
		return
	}
	perHost := agentcfg.NeedsSecret(svc.Module)
	name := "Auto: " + serviceNames[svc.Key] + " (" + a.Tenant + ")"
	if svc.OS == "" {
		// a service of both systems (disk health): the profile is limited to the system's OS, one per OS
		name = "Auto: " + serviceNames[svc.Key] + " (" + a.Tenant + ", " + a.OS + ")"
	}
	if perHost {
		name = "Auto: " + serviceNames[svc.Key] + " – " + a.AgentID
	}
	profiles, err := s.opt.Store.ListProfiles(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	p := store.Profile{Name: name, TenantID: tenantID, OS: a.OS, Hosts: []string{a.AgentID}, Enabled: true}
	mod := agentcfg.Module{Key: newKey(), Type: svc.Module, Paths: svc.Paths}
	if i := slices.IndexFunc(profiles, func(x store.Profile) bool { return x.Name == name }); i >= 0 {
		// add the system to the existing profile (keep its modules; a database profile gets the new connection)
		p = profiles[i]
		p.Enabled = true
		if !slices.ContainsFunc(p.Hosts, func(h string) bool { return strings.EqualFold(h, a.AgentID) }) {
			p.Hosts = append(p.Hosts, a.AgentID)
		}
		var mods []agentcfg.Module
		if json.Unmarshal(p.Modules, &mods) == nil {
			if j := slices.IndexFunc(mods, func(m agentcfg.Module) bool { return m.Type == svc.Module }); j >= 0 {
				mod = mods[j]
			}
		}
	}
	modsJSON, _ := json.Marshal([]agentcfg.Module{mod})
	p.Modules = modsJSON
	secrets := agentcfg.ProfileSecrets{}
	if perHost {
		secrets[mod.Key] = map[string]string{"dsn": dsn}
	}
	secretsJSON, _ := json.Marshal(secrets)
	p.Secret, p.SealSecret = nil, s.sealFor(store.TableProfiles, secretsJSON)
	if _, err := s.opt.Store.SaveProfile(r.Context(), p); err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "agent.monitor", a.AgentID, map[string]any{"service": svc.Key, "profile": name})
	sugg, err := s.suggestionsFor(r, []store.Agent{a})
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"profile": name, "suggestions": orEmpty(sugg[a.ID])})
}

func (s *Server) tenantID(r *http.Request, slug string) (*int64, error) {
	tenants, err := s.opt.Store.ListTenants(r.Context())
	if err != nil {
		return nil, err
	}
	for _, t := range tenants {
		if t.Slug == slug {
			return &t.ID, nil
		}
	}
	return nil, nil
}

func orEmpty[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}
