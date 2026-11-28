// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"ironwatch/internal/store"
)

const (
	maintenanceMaxDuration = 31 * 24 * time.Hour
	maintenanceMaxAhead    = 366 * 24 * time.Hour
	maintenanceHistory     = 7 * 24 * time.Hour // ended windows stay visible this long
)

type maintenanceView struct {
	store.MaintenanceWindow
	State string `json:"state"` // planned | active | ended
}

func maintenanceState(w store.MaintenanceWindow, now time.Time) string {
	switch {
	case now.Before(w.StartsAt):
		return "planned"
	case now.Before(w.EndsAt):
		return "active"
	}
	return "ended"
}

// visibleMaintenance returns the windows the user may see: global ones and those of their tenants.
func visibleMaintenance(sc scope, list []store.MaintenanceWindow) []store.MaintenanceWindow {
	out := list[:0:0]
	for _, w := range list {
		if w.Tenant == "" || sc.allows(w.Tenant) {
			out = append(out, w)
		}
	}
	return out
}

// activeMaintenance loads the windows in effect now (errors are logged, not fatal for the caller).
func (s *Server) activeMaintenance(r *http.Request, now time.Time) []store.MaintenanceWindow {
	list, err := s.opt.Store.MaintenanceSince(r.Context(), now)
	if err != nil {
		s.log.Warn("maintenance windows unreadable", "err", err)
		return nil
	}
	return list
}

func (s *Server) listMaintenance(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	list, err := s.opt.Store.MaintenanceSince(r.Context(), now.Add(-maintenanceHistory))
	if err != nil {
		s.internalError(w, err)
		return
	}
	list = visibleMaintenance(requestScope(r), list)
	out := make([]maintenanceView, 0, len(list))
	for _, m := range list {
		out = append(out, maintenanceView{MaintenanceWindow: m, State: maintenanceState(m, now)})
	}
	writeJSON(w, http.StatusOK, map[string]any{"windows": out})
}

func (s *Server) createMaintenance(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Tenant   string     `json:"tenant"`
		Site     string     `json:"site"`
		Host     string     `json:"host"`
		StartsAt *time.Time `json:"startsAt"` // nil = now
		EndsAt   *time.Time `json:"endsAt"`
		Minutes  int        `json:"durationMinutes"` // alternative to endsAt
		Reason   string     `json:"reason"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	now := time.Now().Truncate(time.Second)
	m := store.MaintenanceWindow{
		Tenant: strings.TrimSpace(req.Tenant), Site: strings.TrimSpace(req.Site), Host: strings.TrimSpace(req.Host),
		Reason: strings.TrimSpace(req.Reason), StartsAt: now,
	}
	sc := requestScope(r)
	switch {
	case m.Tenant == "" && !sc.all:
		// users restricted to tenants cannot silence everything
		fieldError(w, "tenant", "required")
		return
	case m.Tenant == "" && (m.Site != "" || m.Host != ""):
		fieldError(w, "tenant", "required")
		return
	case m.Tenant != "" && !sc.allows(m.Tenant):
		fieldError(w, "tenant", "unknown tenant")
		return
	case m.Site != "" && m.Host != "":
		fieldError(w, "host", "either site or system")
		return
	}
	for field, v := range map[string]string{"tenant": m.Tenant, "site": m.Site, "host": m.Host} {
		if utf8.RuneCountInString(v) > 200 {
			fieldError(w, field, "max 200 characters")
			return
		}
	}
	if m.Reason == "" || utf8.RuneCountInString(m.Reason) > 500 {
		fieldError(w, "reason", "1-500 characters")
		return
	}
	if req.StartsAt != nil && req.StartsAt.After(now) {
		m.StartsAt = req.StartsAt.Truncate(time.Second)
	}
	switch {
	case req.EndsAt != nil && req.Minutes == 0:
		m.EndsAt = req.EndsAt.Truncate(time.Second)
	case req.EndsAt == nil && req.Minutes > 0:
		m.EndsAt = m.StartsAt.Add(time.Duration(req.Minutes) * time.Minute)
	default:
		fieldError(w, "endsAt", "end or duration required")
		return
	}
	if m.StartsAt.Sub(now) > maintenanceMaxAhead {
		fieldError(w, "startsAt", "max one year ahead")
		return
	}
	if !m.EndsAt.After(m.StartsAt) || !m.EndsAt.After(now) {
		fieldError(w, "endsAt", "must be after the start and in the future")
		return
	}
	if m.EndsAt.Sub(m.StartsAt) > maintenanceMaxDuration {
		fieldError(w, "endsAt", "max 31 days")
		return
	}
	uid := currentUser(r).ID
	id, err := s.opt.Store.CreateMaintenance(r.Context(), m, &uid)
	if err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "maintenance.created", maintenanceTarget(m), map[string]any{
		"startsAt": m.StartsAt, "endsAt": m.EndsAt, "reason": m.Reason,
	})
	created, err := s.opt.Store.MaintenanceByID(r.Context(), id)
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, maintenanceView{MaintenanceWindow: created, State: maintenanceState(created, time.Now())})
}

// deleteMaintenance ends an active window now or removes a planned one.
func (s *Server) deleteMaintenance(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	m, err := s.opt.Store.MaintenanceByID(r.Context(), id)
	sc := requestScope(r)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !(sc.all || (m.Tenant != "" && sc.allows(m.Tenant)))) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	now := time.Now()
	switch maintenanceState(m, now) {
	case "planned":
		err = s.opt.Store.DeleteMaintenance(r.Context(), id, now)
		if err == nil {
			s.audit(r, "maintenance.deleted", maintenanceTarget(m), map[string]any{"reason": m.Reason})
		}
	case "active":
		err = s.opt.Store.EndMaintenance(r.Context(), id, now)
		if err == nil {
			s.audit(r, "maintenance.ended", maintenanceTarget(m), map[string]any{"reason": m.Reason})
		}
	default:
		apiError(w, http.StatusConflict, "ended", "")
		return
	}
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusConflict, "changed", "")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func maintenanceTarget(m store.MaintenanceWindow) string {
	switch {
	case m.Tenant == "":
		return "*"
	case m.Host != "":
		return m.Tenant + "/" + m.Host
	case m.Site != "":
		return m.Tenant + "/site:" + m.Site
	}
	return m.Tenant
}
