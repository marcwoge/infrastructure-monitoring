// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"ironwatch/internal/logproc"
	"ironwatch/internal/logquery"
	"ironwatch/internal/store"
)

// validateLogProc normalizes and checks a log processing rule; it writes the error response itself.
func validateLogProc(w http.ResponseWriter, l *store.LogProcessingRule) bool {
	l.Name = strings.TrimSpace(l.Name)
	if l.Name == "" || utf8.RuneCountInString(l.Name) > 100 {
		fieldError(w, "name", "1-100 characters")
		return false
	}
	if err := l.Spec.Validate(); err != nil {
		var fe *logproc.FieldError
		if errors.As(err, &fe) {
			fieldError(w, "spec."+fe.Field, fe.Msg)
		} else {
			fieldError(w, "spec", err.Error())
		}
		return false
	}
	return true
}

func logProcAudit(l store.LogProcessingRule) map[string]any {
	return map[string]any{"spec": l.Spec, "enabled": l.Enabled}
}

func (s *Server) listLogProcessing(w http.ResponseWriter, r *http.Request) {
	rules, err := s.opt.Store.ListLogProcessingRules(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules, "sources": logproc.Sources})
}

func (s *Server) createLogProcessing(w http.ResponseWriter, r *http.Request) {
	var l store.LogProcessingRule
	if !decodeJSON(w, r, &l) || !validateLogProc(w, &l) {
		return
	}
	id, err := s.opt.Store.CreateLogProcessingRule(r.Context(), l)
	if err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "log_processing.created", l.Name, logProcAudit(l))
	s.writeLogProc(w, r, id, http.StatusCreated)
}

func (s *Server) updateLogProcessing(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var l store.LogProcessingRule
	if !decodeJSON(w, r, &l) || !validateLogProc(w, &l) {
		return
	}
	l.ID = id
	if err := s.opt.Store.UpdateLogProcessingRule(r.Context(), l); errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "log_processing.updated", l.Name, logProcAudit(l))
	s.writeLogProc(w, r, id, http.StatusOK)
}

func (s *Server) writeLogProc(w http.ResponseWriter, r *http.Request, id int64, status int) {
	l, err := s.opt.Store.LogProcessingRule(r.Context(), id)
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, status, l)
}

func (s *Server) deleteLogProcessing(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	l, err := s.opt.Store.LogProcessingRule(r.Context(), id)
	if err == nil {
		err = s.opt.Store.DeleteLogProcessingRule(r.Context(), id)
	}
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "log_processing.deleted", l.Name, nil)
	w.WriteHeader(http.StatusNoContent)
}

// logProcSamples is how many recent lines the preview uses when no lines are given.
const logProcSamples = 10

// testLogProcessing previews a (not yet saved) rule: on the lines given, or on the latest lines in its scope.
// Stored lines have already passed the active rules.
func (s *Server) testLogProcessing(w http.ResponseWriter, r *http.Request) {
	var req struct {
		store.LogProcessingRule
		Lines []string `json:"lines"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		req.Name = "test"
	}
	if !validateLogProc(w, &req.LogProcessingRule) {
		return
	}
	if len(req.Lines) > 50 {
		fieldError(w, "lines", "at most 50 lines")
		return
	}
	salt, err := s.opt.Store.LogMaskSalt(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	type sample struct {
		Tenant string            `json:"tenant"`
		Host   string            `json:"host"`
		Source string            `json:"source"`
		Time   string            `json:"time,omitempty"`
		Before string            `json:"before"`
		After  string            `json:"after"`
		Fields map[string]string `json:"fields"`
	}
	var samples []sample
	for _, line := range req.Lines {
		if strings.TrimSpace(line) != "" {
			samples = append(samples, sample{Before: line})
		}
	}
	fromLogs := len(samples) == 0
	if fromLogs {
		if !s.dataAvailable(w) {
			return
		}
		sc := req.Spec.Scope
		q := logquery.Build("", logquery.Filter{Tenants: sc.Tenants, Hosts: sc.Hosts, Sources: sc.Sources}) +
			" | sort by (_time desc) limit " + strconv.Itoa(logProcSamples)
		end := time.Now()
		rows, err := s.opt.Data.Logs(r.Context(), q, end.Add(-24*time.Hour), end, logProcSamples)
		if err != nil {
			s.upstreamError(w, err)
			return
		}
		for _, e := range rows {
			samples = append(samples, sample{Tenant: e["tenant"], Host: e["host"], Source: e["source"], Time: e["_time"], Before: e["_msg"]})
		}
	}
	spec := req.Spec
	if !fromLogs {
		spec.Scope = logproc.Scope{} // pasted lines have no labels: test the rule itself
	}
	rule := []logproc.Rule{{Name: req.Name, Spec: spec}}
	for i := range samples {
		sm := &samples[i]
		res := logproc.Apply(rule, salt, logproc.Labels{Tenant: sm.Tenant, Host: sm.Host, Source: sm.Source}, sm.Before)
		sm.After, sm.Fields = res.Line, res.Fields
	}
	if samples == nil {
		samples = []sample{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"fromLogs": fromLogs, "samples": samples})
}
