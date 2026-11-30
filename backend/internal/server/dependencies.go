// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"strings"

	"ironwatch/internal/alerting"
	"ironwatch/internal/store"
	"ironwatch/internal/upstream"
)

// systemRef is a system shown with its dependencies (ID 0 = not visible to the user or not in the registry).
type systemRef struct {
	ID     int64  `json:"id,omitempty"`
	Tenant string `json:"tenant"`
	Host   string `json:"host"`
	Source string `json:"source,omitempty"`
}

// dependencies computes the dependency map like the alert engine does.
func (s *Server) dependencies(ctx context.Context, hosts []store.HostRecord) (map[alerting.SystemKey]alerting.Parent, error) {
	query := func(ctx context.Context, q string) ([]upstream.Sample, error) {
		if s.opt.Data == nil {
			return nil, nil // no metrics: no guests of hypervisors
		}
		return s.opt.Data.QueryFiltered(ctx, q, "")
	}
	return alerting.Dependencies(ctx, s.opt.Store, query, hosts)
}

// hostDependency shows what a system depends on (set by an administrator or found automatically) and which
// systems depend on it.
func (s *Server) hostDependency(w http.ResponseWriter, r *http.Request) {
	if !s.dataAvailable(w) {
		return
	}
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	host, err := s.opt.Store.HostByID(r.Context(), id)
	sc := requestScope(r)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !sc.allows(host.Tenant)) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	hosts, err := s.opt.Store.ListHosts(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	deps, err := s.dependencies(r.Context(), hosts)
	if err != nil {
		apiError(w, http.StatusBadGateway, "upstream", err.Error())
		return
	}
	ids := map[alerting.SystemKey]store.HostRecord{}
	for _, h := range hosts {
		ids[alerting.SystemKey{Tenant: h.Tenant, Host: strings.ToLower(h.Host)}] = h
	}
	ref := func(tenant, name, source string) systemRef {
		out := systemRef{Tenant: tenant, Host: name, Source: source}
		if h, ok := ids[alerting.SystemKey{Tenant: tenant, Host: strings.ToLower(name)}]; ok && sc.allows(tenant) {
			out.ID, out.Host = h.ID, h.Host
		}
		return out
	}
	self := alerting.SystemKey{Tenant: host.Tenant, Host: strings.ToLower(host.Host)}
	resp := map[string]any{"parent": nil, "dependents": []systemRef{}}
	if p, ok := deps[self]; ok && (sc.allows(p.Tenant) || p.Source == alerting.DepManual) {
		resp["parent"] = ref(p.Tenant, p.Host, p.Source)
	}
	var dependents []systemRef
	for child, p := range deps {
		if strings.EqualFold(p.Host, host.Host) && p.Tenant == host.Tenant && sc.allows(child.Tenant) {
			name := child.Host
			if h, ok := ids[child]; ok {
				name = h.Host
			}
			dependents = append(dependents, ref(child.Tenant, name, p.Source))
		}
	}
	sort.Slice(dependents, func(i, j int) bool { return dependents[i].Host < dependents[j].Host })
	if dependents != nil {
		resp["dependents"] = dependents
	}
	writeJSON(w, http.StatusOK, resp)
}

// setHostParent sets (or clears) the system a system depends on; it replaces what was found automatically.
func (s *Server) setHostParent(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req struct {
		Tenant string `json:"tenant"`
		Host   string `json:"host"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	host, err := s.opt.Store.HostByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	req.Host = strings.TrimSpace(req.Host)
	if req.Host != "" {
		if req.Tenant == "" {
			req.Tenant = host.Tenant
		}
		if req.Tenant == host.Tenant && strings.EqualFold(req.Host, host.Host) {
			fieldError(w, "host", "a system cannot depend on itself")
			return
		}
		hosts, err := s.opt.Store.ListHosts(r.Context())
		if err != nil {
			s.internalError(w, err)
			return
		}
		found := false
		for _, h := range hosts {
			if h.Tenant == req.Tenant && strings.EqualFold(h.Host, req.Host) {
				req.Host, found = h.Host, true
				break
			}
		}
		if !found {
			fieldError(w, "host", "unknown system")
			return
		}
		// no cycles, also through dependencies found automatically (a switch polled by the site collector, guests of
		// a hypervisor …): in a cycle every outage would be a follow-on fault and none would be notified
		deps, err := s.dependencies(r.Context(), hosts)
		if err != nil {
			apiError(w, http.StatusBadGateway, "upstream", err.Error())
			return
		}
		if alerting.Reaches(deps, alerting.SystemKey{Tenant: req.Tenant, Host: req.Host}, alerting.SystemKey{Tenant: host.Tenant, Host: host.Host}) {
			fieldError(w, "host", "this system already depends on "+host.Host+" (directly or through others): that would be a cycle")
			return
		}
	}
	if err := s.opt.Store.SetHostParent(r.Context(), id, req.Tenant, req.Host); err != nil {
		s.internalError(w, err)
		return
	}
	s.topo.invalidate()
	s.audit(r, "host.parent_set", host.Tenant+"/"+host.Host, map[string]any{"parent": req.Tenant + "/" + req.Host})
	w.WriteHeader(http.StatusNoContent)
}
