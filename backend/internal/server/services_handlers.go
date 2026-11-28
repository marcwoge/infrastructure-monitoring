// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"ironwatch/internal/alerting"
	"ironwatch/internal/store"
	"ironwatch/internal/upstream"
)

type serviceSummary struct {
	Running  int `json:"running"`
	Starting int `json:"starting"`
	Failed   int `json:"failed"`
	Inactive int `json:"inactive"`
	Ignored  int `json:"ignored"`
}

// listServices returns the services of all visible systems, or of one system (?hostId=), problems first.
func (s *Server) listServices(w http.ResponseWriter, r *http.Request) {
	if !s.dataAvailable(w) {
		return
	}
	sc := requestScope(r)
	filter := scopeFilter(sc)
	if raw := r.URL.Query().Get("hostId"); raw != "" {
		id, err := strconv.ParseInt(raw, 10, 64)
		var host store.HostRecord
		if err == nil {
			host, err = s.opt.Store.HostByID(r.Context(), id)
		}
		if err != nil || !sc.allows(host.Tenant) {
			apiError(w, http.StatusNotFound, "not_found", "")
			return
		}
		filter = labelFilter("tenant", host.Tenant, "host", host.Host)
	}
	ignores, err := s.opt.Store.ListServiceIgnores(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	states, err := alerting.ServiceStates(r.Context(), func(ctx context.Context, q string) ([]upstream.Sample, error) {
		return s.opt.Data.QueryFiltered(ctx, q, filter)
	}, ignores)
	if err != nil {
		s.upstreamError(w, err)
		return
	}
	sum := serviceSummary{}
	out := make([]alerting.ServiceState, 0, len(states))
	for _, st := range states {
		if !sc.allows(st.Tenant) {
			continue
		}
		out = append(out, st)
		switch {
		case st.State == alerting.SvcFailed && st.Ignored:
			sum.Ignored++
		case st.State == alerting.SvcFailed:
			sum.Failed++
		case st.State == alerting.SvcRunning:
			sum.Running++
		case st.State == alerting.SvcStarting:
			sum.Starting++
		default:
			sum.Inactive++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"services": out, "summary": sum})
}

// setServiceIgnored marks a service on a system as expected to be down, or undoes it.
func (s *Server) setServiceIgnored(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Tenant  string `json:"tenant"`
		Host    string `json:"host"`
		Service string `json:"service"`
		Ignored bool   `json:"ignored"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	req.Service = strings.TrimSpace(req.Service)
	switch {
	case !requestScope(r).allows(req.Tenant) || req.Tenant == "":
		fieldError(w, "tenant", "unknown tenant")
		return
	case !objectName.MatchString(req.Host):
		fieldError(w, "host", "invalid host name")
		return
	case req.Service == "" || len(req.Service) > 256 || strings.ContainsAny(req.Service, "\n\r"):
		fieldError(w, "service", "invalid service name")
		return
	}
	var err error
	if req.Ignored {
		err = s.opt.Store.AddServiceIgnore(r.Context(), store.ServiceIgnore{Tenant: req.Tenant, Host: req.Host, Service: req.Service, CreatedBy: currentUser(r).Username})
	} else if err = s.opt.Store.DeleteServiceIgnore(r.Context(), req.Tenant, req.Host, req.Service); errors.Is(err, store.ErrNotFound) {
		err = nil
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	action := "service.unignored"
	if req.Ignored {
		action = "service.ignored"
	}
	s.audit(r, action, req.Host+": "+req.Service, map[string]any{"tenant": req.Tenant})
	w.WriteHeader(http.StatusNoContent)
}
