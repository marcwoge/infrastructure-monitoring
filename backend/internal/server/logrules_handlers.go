// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"ironwatch/internal/alerting"
	"ironwatch/internal/logquery"
	"ironwatch/internal/notify"
	"ironwatch/internal/store"
)

// validateLogRule normalizes and checks a log rule; it writes the error response itself.
func validateLogRule(w http.ResponseWriter, l *store.LogRule) bool {
	l.Name = strings.TrimSpace(l.Name)
	f := &l.Filter
	f.Text = strings.TrimSpace(f.Text)
	f.Tenants, f.Hosts, f.Sources, f.Levels = nonEmpty(f.Tenants), nonEmpty(f.Hosts), nonEmpty(f.Sources), nonEmpty(f.Levels)
	switch {
	case l.Name == "" || utf8.RuneCountInString(l.Name) > 100:
		fieldError(w, "name", "1-100 characters")
	case utf8.RuneCountInString(f.Text) > 500:
		fieldError(w, "filter.text", "at most 500 characters")
	case slices.ContainsFunc(f.Levels, func(c string) bool { return !slices.Contains(logquery.Classes, c) }):
		fieldError(w, "filter.levels", "error, warning or info")
	case logquery.Build("", l.Filter) == "*":
		fieldError(w, "filter", "empty")
	case l.Threshold < 1 || l.Threshold > 1000000:
		fieldError(w, "threshold", "1-1000000")
	case l.WindowMinutes < 1 || l.WindowMinutes > 1440:
		fieldError(w, "windowMinutes", "1-1440 minutes")
	case !notify.Severity(l.Severity).Valid():
		fieldError(w, "severity", "invalid")
	default:
		return true
	}
	return false
}

func (s *Server) listLogRules(w http.ResponseWriter, r *http.Request) {
	rules, err := s.opt.Store.ListLogRules(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
}

func (s *Server) createLogRule(w http.ResponseWriter, r *http.Request) {
	var l store.LogRule
	if !decodeJSON(w, r, &l) || !validateLogRule(w, &l) {
		return
	}
	id, err := s.opt.Store.CreateLogRule(r.Context(), l)
	if err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "log_rule.created", l.Name, map[string]any{"filter": l.Filter, "threshold": l.Threshold, "windowMinutes": l.WindowMinutes})
	s.writeLogRule(w, r, id, http.StatusCreated)
}

func (s *Server) updateLogRule(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var l store.LogRule
	if !decodeJSON(w, r, &l) || !validateLogRule(w, &l) {
		return
	}
	l.ID = id
	if err := s.opt.Store.UpdateLogRule(r.Context(), l); errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "log_rule.updated", l.Name, map[string]any{"filter": l.Filter, "threshold": l.Threshold, "windowMinutes": l.WindowMinutes, "enabled": l.Enabled})
	s.writeLogRule(w, r, id, http.StatusOK)
}

func (s *Server) writeLogRule(w http.ResponseWriter, r *http.Request, id int64, status int) {
	l, err := s.opt.Store.LogRule(r.Context(), id)
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, status, l)
}

func (s *Server) deleteLogRule(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	l, err := s.opt.Store.LogRule(r.Context(), id)
	if err == nil {
		err = s.opt.Store.DeleteLogRule(r.Context(), id)
	}
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "log_rule.deleted", l.Name, nil)
	w.WriteHeader(http.StatusNoContent)
}

// testLogRule runs a (not yet saved) rule against the logs of its last window: matches per system and whether
// the rule would raise an alert there.
func (s *Server) testLogRule(w http.ResponseWriter, r *http.Request) {
	if !s.dataAvailable(w) {
		return
	}
	var l store.LogRule
	if !decodeJSON(w, r, &l) {
		return
	}
	if strings.TrimSpace(l.Name) == "" {
		l.Name = "test"
	}
	if !validateLogRule(w, &l) {
		return
	}
	end := time.Now()
	matches, err := alerting.MatchLogs(r.Context(), s.opt.Data, "", l.Filter, 1, end.Add(-time.Duration(l.WindowMinutes)*time.Minute), end)
	if err != nil {
		s.upstreamError(w, err)
		return
	}
	type match struct {
		alerting.LogMatch
		Fires bool `json:"fires"`
	}
	out := make([]match, 0, len(matches))
	for _, m := range matches {
		out = append(out, match{LogMatch: m, Fires: m.Count >= l.Threshold})
	}
	writeJSON(w, http.StatusOK, map[string]any{"query": logquery.Build("", l.Filter), "matches": out})
}
