// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"ironwatch/internal/agentcfg"
	"ironwatch/internal/logquery"
	"ironwatch/internal/store"
)

// Syslog from senders that are not configured as a device (#42).
//
// Tenant assignment of syslog lines:
//   - Site collectors push through the gateway, which sets the tenant of their token on every line
//     (forward_auth → extra_fields=tenant=…). Their unknown senders therefore always belong to the
//     collector's tenant; a collector cannot choose another one.
//   - The central collector writes directly to VictoriaLogs. Known senders get the tenant of their device
//     or package instance from its generated relabel rules; unknown senders get the default tenant set
//     here (collector_syslog_defaults, ” = central), otherwise no tenant – then only unrestricted users
//     see them.

const (
	unknownSendersLimit = 1000
	sampleMaxLen        = 500
)

func (s *Server) getSyslogSettings(w http.ResponseWriter, r *http.Request) {
	defaults, err := s.opt.Store.SyslogDefaults(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	agents, err := s.opt.Store.ListAgents(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	type siteCollector struct {
		Collector string `json:"collector"`
		Tenant    string `json:"tenant"`
		Site      string `json:"site,omitempty"`
	}
	sites := []siteCollector{}
	for _, a := range agents {
		if a.Kind == agentcfg.KindCollector && a.Tenant != agentcfg.CentralTenant {
			sites = append(sites, siteCollector{Collector: a.AgentID, Tenant: a.Tenant, Site: a.Site})
		}
	}
	var central *int64
	if d, ok := defaults[""]; ok {
		central = &d.TenantID
	}
	writeJSON(w, http.StatusOK, map[string]any{"centralTenantId": central, "siteCollectors": sites})
}

func (s *Server) putSyslogSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Collector string `json:"collector"`
		TenantID  *int64 `json:"tenantId"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Collector != "" {
		// the gateway sets the token's tenant on everything a site collector sends
		fieldError(w, "collector", "site collectors always assign their own tenant")
		return
	}
	err := s.opt.Store.SetSyslogDefault(r.Context(), req.Collector, req.TenantID)
	if errors.Is(err, store.ErrInUse) {
		fieldError(w, "tenantId", "unknown tenant")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "syslog.default_tenant", "central", map[string]any{"tenantId": req.TenantID})
	w.WriteHeader(http.StatusNoContent)
}

// unknownSender is a syslog sender without device, aggregated per collector, tenant and address.
type unknownSender struct {
	SourceIP  string `json:"sourceIp"`
	Host      string `json:"host,omitempty"` // host name from the last message
	Collector string `json:"collector"`      // ” = central collector
	// CollectorUnknown: lines of a site collector from before the collector label, not identifiable
	CollectorUnknown bool   `json:"collectorUnknown,omitempty"`
	Tenant           string `json:"tenant"` // ” = without tenant
	FirstSeen        string `json:"firstSeen"`
	LastSeen         string `json:"lastSeen"`
	Messages         int64  `json:"messages"`
	Sample           string `json:"sample,omitempty"`
}

// knownSenders returns the sender addresses that collectors map to a device or package instance, by
// collector (” = central), as the generated configurations do (agentcfg.Service.target).
func (s *Server) knownSenders(r *http.Request) (map[string]map[string]bool, error) {
	known := map[string]map[string]bool{}
	add := func(collector, addr string) {
		if known[collector] == nil {
			known[collector] = map[string]bool{}
		}
		known[collector][addr] = true
	}
	devices, err := s.opt.Store.ListDevices(r.Context())
	if err != nil {
		return nil, err
	}
	for _, d := range devices {
		if d.Enabled {
			add(d.Collector, d.Address)
		}
	}
	if s.opt.Extensions != nil {
		_, senders, err := s.opt.Extensions.Syslog(r.Context())
		if err != nil {
			return nil, err
		}
		for _, p := range senders {
			add(p.Collector, p.Address)
		}
	}
	return known, nil
}

// unknownSenders lists syslog senders that are not configured, within the user's tenants: restricted
// users see those assigned to their tenants, unassigned ones only unrestricted users.
func (s *Server) unknownSenders(w http.ResponseWriter, r *http.Request) {
	if !s.dataAvailable(w) {
		return
	}
	rng := parseRange(r, "7d")
	end := time.Now()
	start := end.Add(-rng.dur)
	sc := requestScope(r)
	query := logsQuery(sc, logquery.Filter{Sources: []string{"syslog"}}) +
		" source_ip:* | stats by (tenant, " + agentcfg.SyslogCollectorLabel + ", os, source_ip) count() messages, min(_time) first, max(_time) last, row_max(_time, host, _msg) sample" +
		" | sort by (last desc) limit " + strconv.Itoa(unknownSendersLimit)
	rows, err := s.opt.Data.Logs(r.Context(), query, start, end, unknownSendersLimit)
	if err != nil {
		s.upstreamError(w, err)
		return
	}
	known, err := s.knownSenders(r)
	if err != nil {
		s.internalError(w, err)
		return
	}
	out := []unknownSender{}
	for _, row := range rows {
		tenant := row["tenant"]
		if !sc.allows(tenant) { // also enforced by the query
			continue
		}
		u := unknownSender{SourceIP: row["source_ip"], Collector: row[agentcfg.SyslogCollectorLabel], Tenant: tenant,
			FirstSeen: row["first"], LastSeen: row["last"]}
		u.Messages, _ = strconv.ParseInt(row["messages"], 10, 64)
		if u.SourceIP == "" {
			continue
		}
		// lines of a site collector carry os="collector" (its external labels); without the collector label
		// they come from a version that did not send it yet
		u.CollectorUnknown = u.Collector == "" && row["os"] == "collector"
		if u.CollectorUnknown {
			if anySiteKnows(known, u.SourceIP) {
				continue
			}
		} else if known[u.Collector][u.SourceIP] {
			continue
		}
		var sample map[string]string
		if json.Unmarshal([]byte(row["sample"]), &sample) == nil {
			u.Host = sample["host"]
			u.Sample = truncateRunes(sample["_msg"], sampleMaxLen)
		}
		out = append(out, u)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].LastSeen > out[j].LastSeen })
	writeJSON(w, http.StatusOK, map[string]any{"senders": out, "truncated": len(rows) >= unknownSendersLimit})
}

func anySiteKnows(known map[string]map[string]bool, ip string) bool {
	for collector, addrs := range known {
		if collector != "" && addrs[ip] {
			return true
		}
	}
	return false
}

func truncateRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return strings.TrimSpace(string([]rune(s)[:n])) + "…"
}
