// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"context"
	"net/http"
	"strings"
	"time"

	"ironwatch/internal/lifecycle"
)

// lifecycleOn: lifecycle data (endoflife.date) is switched on and loaded.
func (s *Server) lifecycleOn() bool {
	st := s.opt.ThreatIntel.Status()
	return st.Enabled && st.EOLCount > 0
}

type lifecycleRow struct {
	lifecycle.Item
	HostID int64  `json:"hostId,omitempty"`
	Tenant string `json:"tenant,omitempty"`
}

// lifecycleRows evaluates the given agents (nil = all) within the scope; nil without lifecycle data.
func (s *Server) lifecycleRows(ctx context.Context, sc securityScope, agentIDs []string) ([]lifecycleRow, error) {
	if !s.lifecycleOn() {
		return nil, nil
	}
	items, err := lifecycle.Evaluate(ctx, s.opt.Security, s.opt.ThreatIntel, agentIDs, time.Now())
	if err != nil {
		return nil, err
	}
	rows := make([]lifecycleRow, 0, len(items))
	for _, it := range items {
		if !sc.allowed(it.AgentID) {
			continue
		}
		ref := sc.ref(it.AgentID, it.Agent)
		rows = append(rows, lifecycleRow{Item: it, HostID: ref.HostID, Tenant: ref.Tenant})
	}
	return rows, nil
}

// lifecycleSummary counts the systems with ended support and those whose support ends soon (not counted twice).
func lifecycleSummary(rows []lifecycleRow) map[string]int {
	worst := map[string]string{}
	for _, r := range rows {
		if r.Lifecycle == nil {
			continue
		}
		a := r.AgentID
		switch r.Lifecycle.Status {
		case "eol":
			worst[a] = "eol"
		case "soon":
			if worst[a] != "eol" {
				worst[a] = "soon"
			}
		}
	}
	out := map[string]int{"eol": 0, "soon": 0}
	for _, st := range worst {
		out[st]++
	}
	return out
}

// GET /api/v1/security/lifecycle – operating systems and tracked software with their end of support.
func (s *Server) securityLifecycle(w http.ResponseWriter, r *http.Request) {
	if !s.securityReady(w, r) {
		return
	}
	sc, err := s.securityScope(r)
	if err != nil {
		s.scopeFailed(w, err)
		return
	}
	agents := sc.agents
	if h := strings.TrimSpace(r.URL.Query().Get("host")); h != "" {
		agents = sc.hostAgents(h)
	}
	rows, err := s.lifecycleRows(r.Context(), sc, agents)
	if err != nil {
		s.securityFailed(w, err)
		return
	}
	var summary map[string]int
	if rows == nil {
		rows = []lifecycleRow{}
	} else {
		summary = lifecycleSummary(rows)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": rows, "summary": summary, "intel": s.opt.ThreatIntel.Status()})
}
