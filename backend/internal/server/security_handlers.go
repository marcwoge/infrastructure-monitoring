// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"context"
	"errors"
	"math"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"ironwatch/internal/security"
	"ironwatch/internal/store"
	"ironwatch/internal/threatintel"
)

// SecuritySource is the read access to the Wazuh security module (implemented by security.Client).
type SecuritySource interface {
	Available() bool
	Events(ctx context.Context, q security.EventQuery) ([]security.Event, int, error)
	Stats(ctx context.Context, q security.EventQuery, step time.Duration) (security.EventStats, error)
	VulnSummary(ctx context.Context, agentIDs []string) ([]security.VulnCounts, error)
	Vulnerabilities(ctx context.Context, q security.VulnQuery) ([]security.Vulnerability, int, error)
	Agents(ctx context.Context) ([]security.Agent, error)
	CVEs(ctx context.Context) ([]string, error)
	Systems(ctx context.Context, agentIDs []string) ([]security.SystemOS, error)
	Packages(ctx context.Context, agentIDs, prefixes, names []string) ([]security.Package, error)
	Recent(ctx context.Context, minLevel int, since time.Time) ([]security.RuleHits, error)
	SCA(ctx context.Context, agentIDs []string) ([]security.SCAResult, error)
	AgentVulns(ctx context.Context, agentIDs, severities, ids []string) ([]security.AgentVuln, bool, error)
}

// exploitedIDs returns the CVEs present in the systems that are in the KEV catalogue (nil without threat intel).
func (s *Server) exploitedIDs(ctx context.Context) ([]string, error) {
	if s.opt.ThreatIntel == nil || s.opt.ThreatIntel.Status().KEVCount == 0 {
		return nil, nil
	}
	all, err := s.opt.Security.CVEs(ctx)
	if err != nil {
		return nil, err
	}
	ids := s.opt.ThreatIntel.Exploited(all)
	if ids == nil {
		ids = []string{}
	}
	return ids, nil
}

// exploitedSummary counts the exploited CVEs and the systems they affect (within the scope).
func (s *Server) exploitedSummary(ctx context.Context, agentIDs []string) (map[string]any, error) {
	ids, err := s.exploitedIDs(ctx)
	if err != nil || ids == nil {
		return nil, err
	}
	list, _, err := s.opt.Security.Vulnerabilities(ctx, security.VulnQuery{AgentIDs: agentIDs, IDs: ids, Limit: 500})
	if err != nil {
		return nil, err
	}
	systems := map[string]bool{}
	for _, v := range list {
		for _, a := range v.AgentIDs {
			systems[a] = true
		}
	}
	return map[string]any{"cves": len(list), "systems": len(systems)}, nil
}

// priority orders vulnerabilities by real-world risk: exploited (KEV) first, then by exploit probability
// (EPSS), then by severity and CVSS score.
func priorityLess(a, b vulnRow) bool {
	if a.Intel.KEV != b.Intel.KEV {
		return a.Intel.KEV
	}
	if a.Intel.EPSS != b.Intel.EPSS {
		return a.Intel.EPSS > b.Intel.EPSS
	}
	if sevRank[a.Severity] != sevRank[b.Severity] {
		return sevRank[a.Severity] < sevRank[b.Severity]
	}
	return a.Score > b.Score
}

var sevRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "pending": 4}

type vulnRow struct {
	security.Vulnerability
	Systems []agentRef       `json:"systems"`
	Intel   threatintel.Info `json:"intel"`
	// Fix is the Debian tracker state per Debian release of the affected systems (empty for other systems).
	Fix []threatintel.DebianFix `json:"fix,omitempty"`
}

// debianFixes looks up the Debian tracker state of a vulnerability for each Debian release it occurs on.
func (s *Server) debianFixes(v security.Vulnerability) []threatintel.DebianFix {
	if s.opt.ThreatIntel == nil {
		return nil
	}
	bins := make([]string, 0, len(v.Packages))
	for _, p := range v.Packages {
		name, _, _ := strings.Cut(p, " ")
		bins = append(bins, name)
	}
	var out []threatintel.DebianFix
	seen := map[string]bool{}
	for _, o := range v.OS {
		rel := threatintel.DebianRelease(o.Platform, o.Version)
		if rel == "" || seen[rel] {
			continue
		}
		seen[rel] = true
		if f, ok := s.opt.ThreatIntel.Debian(v.ID, rel, bins); ok {
			out = append(out, f)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Release < out[j].Release })
	return out
}

// securityScope ties Wazuh agents to Ironwatch tenants and systems (see security.Binding): an agent belongs to
// the tenant whose Wazuh group it was enrolled into, and to that tenant's system with the agent's name. Findings
// are selected by agent ID, so systems with the same name in different tenants never share findings. Users
// limited to tenants see only agents of their tenants; agents without tenant (e.g. the Wazuh manager) only
// administrators.
type securityScope struct {
	agents []string // agent IDs, nil = all
	bind   security.Binding
	allow  func(tenant string) bool
	hosts  map[string]store.HostRecord // tenant|lower-case host name → system (of the allowed tenants)
}

func (s *Server) securityScope(r *http.Request) (securityScope, error) {
	hosts, err := s.opt.Store.ListHosts(r.Context())
	if err != nil {
		return securityScope{}, err
	}
	agents, err := s.opt.Security.Agents(r.Context())
	if err != nil {
		return securityScope{}, errWazuh{err}
	}
	sc := requestScope(r)
	out := securityScope{hosts: map[string]store.HostRecord{}, allow: sc.allows}
	hostTenants := map[string][]string{}
	for _, h := range hosts {
		l := strings.ToLower(h.Host)
		// all tenants count for the binding: a name in two tenants must not map to either of them
		hostTenants[l] = append(hostTenants[l], h.Tenant)
		if sc.allows(h.Tenant) {
			out.hosts[h.Tenant+"|"+l] = h
		}
	}
	out.bind = security.Bind(agents, hostTenants)
	if !sc.all {
		out.agents = out.bind.IDs(sc.allows, "")
	}
	return out, nil
}

// errWazuh marks failures of the Wazuh API (answered with 503 instead of 500).
type errWazuh struct{ error }

func (e errWazuh) Unwrap() error { return e.error }

// scopeFailed answers a failed securityScope.
func (s *Server) scopeFailed(w http.ResponseWriter, err error) {
	var we errWazuh
	if errors.As(err, &we) {
		s.securityFailed(w, err)
		return
	}
	s.internalError(w, err)
}

// allowed reports whether findings of the agent are visible in the scope.
func (sc securityScope) allowed(agentID string) bool {
	if sc.agents == nil {
		return true
	}
	t := sc.bind.Tenant(agentID)
	return t != "" && sc.allow(t)
}

// hostAgents returns the IDs of the visible agents with the given host name (case-insensitive).
func (sc securityScope) hostAgents(name string) []string {
	all := func(string) bool { return true }
	if sc.agents != nil {
		all = sc.allow
	}
	ids := sc.bind.IDs(all, name)
	if sc.agents == nil {
		// administrators also see agents without tenant
		for _, a := range sc.bind.Agents() {
			if sc.bind.Tenant(a.ID) == "" && strings.EqualFold(a.Name, name) {
				ids = append(ids, a.ID)
			}
		}
	}
	return ids
}

// securityReady answers 404/503 when the security module is off or not reachable; true = go on.
func (s *Server) securityReady(w http.ResponseWriter, r *http.Request) bool {
	if s.opt.Security == nil || !s.opt.Security.Available() {
		apiError(w, http.StatusNotFound, "security_unavailable", "the security module (Wazuh) is not installed")
		return false
	}
	is, err := s.loadIntegrations(r.Context())
	if err != nil {
		s.internalError(w, err)
		return false
	}
	if !is.Wazuh.Enabled {
		apiError(w, http.StatusNotFound, "security_disabled", "the security module is switched off (Settings → Integrations)")
		return false
	}
	return true
}

func (s *Server) securityFailed(w http.ResponseWriter, err error) {
	s.log.Warn("security query failed", "err", err)
	apiError(w, http.StatusServiceUnavailable, "security_unreachable", "Wazuh does not answer – it may still be starting")
}

// agentRef adds the Ironwatch tenant and system of an agent to API responses.
type agentRef struct {
	AgentID string `json:"agentId,omitempty"`
	Agent   string `json:"agent"`
	HostID  int64  `json:"hostId,omitempty"`
	Tenant  string `json:"tenant,omitempty"`
}

func (sc securityScope) ref(agentID, name string) agentRef {
	ref := agentRef{AgentID: agentID, Agent: name}
	t := sc.bind.TenantOf(agentID, name)
	if t == "" || (sc.allow != nil && !sc.allow(t)) {
		return ref
	}
	ref.Tenant = t
	if h, ok := sc.hosts[t+"|"+strings.ToLower(name)]; ok {
		ref.HostID = h.ID
	}
	return ref
}

// GET /api/v1/security/overview?range= – key figures, event history, agents and vulnerabilities per system.
func (s *Server) securityOverview(w http.ResponseWriter, r *http.Request) {
	if !s.securityReady(w, r) {
		return
	}
	sc, err := s.securityScope(r)
	if err != nil {
		s.scopeFailed(w, err)
		return
	}
	ctx := r.Context()
	tr := parseRange(r, "24h")
	now := time.Now()
	step := tr.step
	var (
		exploited map[string]any
		xerr      error
		lcRows    []lifecycleRow
		lerr      error
	)
	if tr.dur/step > 48 {
		step = tr.dur / 48
	}
	q := security.EventQuery{AgentIDs: sc.agents, From: now.Add(-tr.dur), To: now}

	var (
		stats   security.EventStats
		vulns   []security.VulnCounts
		errs    [2]error
		recentQ = q
		recent  []security.Event
		rerr    error
	)
	recentQ.MinLevel, recentQ.Limit = 7, 10
	runAll(
		func() { stats, errs[0] = s.opt.Security.Stats(ctx, q, step) },
		func() { vulns, errs[1] = s.opt.Security.VulnSummary(ctx, sc.agents) },
		func() { recent, _, rerr = s.opt.Security.Events(ctx, recentQ) },
		func() { exploited, xerr = s.exploitedSummary(ctx, sc.agents) },
		func() { lcRows, lerr = s.lifecycleRows(ctx, sc, sc.agents) },
	)
	if xerr != nil {
		s.log.Warn("exploited vulnerabilities", "err", xerr)
	}
	if lerr != nil {
		s.log.Warn("software lifecycle", "err", lerr)
	}
	var lcSummary map[string]int
	if lcRows != nil {
		lcSummary = lifecycleSummary(lcRows)
	}
	for _, e := range append(errs[:], rerr) {
		if e != nil {
			s.securityFailed(w, e)
			return
		}
	}

	type agentRow struct {
		agentRef
		security.Agent
		Events map[string]int `json:"events"`
		Vulns  map[string]int `json:"vulns"`
	}
	vulnBy := map[string]security.VulnCounts{}
	totals := map[string]int{}
	for _, v := range vulns {
		vulnBy[v.AgentID] = v
	}
	rows := []agentRow{}
	status := map[string]int{}
	for _, a := range sc.bind.Agents() {
		if !sc.allowed(a.ID) {
			continue
		}
		v := vulnBy[a.ID]
		for k, n := range v.Counts {
			totals[k] += n
		}
		status[a.Status]++
		rows = append(rows, agentRow{agentRef: sc.ref(a.ID, a.Name), Agent: a, Events: nonNil(stats.ByAgent[a.ID]), Vulns: nonNil(v.Counts)})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Name < rows[j].Name })

	type eventRow struct {
		security.Event
		HostID int64 `json:"hostId,omitempty"`
	}
	rec := make([]eventRow, 0, len(recent))
	for _, e := range recent {
		rec = append(rec, eventRow{Event: e, HostID: sc.ref(e.AgentID, e.Agent).HostID})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"range":     tr.name,
		"events":    stats,
		"recent":    rec,
		"agents":    rows,
		"status":    status,
		"vulns":     totals,
		"topRules":  stats.TopRules,
		"exploited": exploited,
		"lifecycle": lcSummary,
		"intel":     s.opt.ThreatIntel.Status(),
	})
}

func nonNil(m map[string]int) map[string]int {
	if m == nil {
		return map[string]int{}
	}
	return m
}

// GET /api/v1/security/events?range=&host=&minLevel=&q=&limit=
func (s *Server) securityEvents(w http.ResponseWriter, r *http.Request) {
	if !s.securityReady(w, r) {
		return
	}
	sc, err := s.securityScope(r)
	if err != nil {
		s.scopeFailed(w, err)
		return
	}
	q := r.URL.Query()
	tr := parseRange(r, "24h")
	now := time.Now()
	eq := security.EventQuery{AgentIDs: sc.agents, From: now.Add(-tr.dur), To: now, Text: q.Get("q"), Limit: 200}
	if host := strings.TrimSpace(q.Get("host")); host != "" {
		eq.AgentIDs = sc.hostAgents(host)
	}
	if n, err := strconv.Atoi(q.Get("minLevel")); err == nil && n >= 0 && n <= 16 {
		eq.MinLevel = n
	}
	if n, err := strconv.Atoi(q.Get("limit")); err == nil && n > 0 && n <= 500 {
		eq.Limit = n
	}
	events, total, err := s.opt.Security.Events(r.Context(), eq)
	if err != nil {
		s.securityFailed(w, err)
		return
	}
	type row struct {
		security.Event
		HostID int64 `json:"hostId,omitempty"`
	}
	out := make([]row, 0, len(events))
	for _, e := range events {
		out = append(out, row{Event: e, HostID: sc.ref(e.AgentID, e.Agent).HostID})
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": out, "total": total, "range": tr.name})
}

// GET /api/v1/security/vulnerabilities?host=&severity=critical,high&q=&limit=
func (s *Server) securityVulnerabilities(w http.ResponseWriter, r *http.Request) {
	if !s.securityReady(w, r) {
		return
	}
	sc, err := s.securityScope(r)
	if err != nil {
		s.scopeFailed(w, err)
		return
	}
	q := r.URL.Query()
	vq := security.VulnQuery{AgentIDs: sc.agents, Text: q.Get("q"), Limit: 200}
	if host := strings.TrimSpace(q.Get("host")); host != "" {
		vq.AgentIDs = sc.hostAgents(host)
		// the same host name can exist in several tenants: with a tenant only its system
		if t := strings.TrimSpace(q.Get("tenant")); t != "" {
			vq.AgentIDs = sc.bind.IDs(func(x string) bool { return x == t && sc.allow(x) }, host)
		}
	}
	for _, sev := range strings.Split(q.Get("severity"), ",") {
		if sev = strings.ToLower(strings.TrimSpace(sev)); sev != "" {
			vq.Severities = append(vq.Severities, sev)
		}
	}
	if n, err := strconv.Atoi(q.Get("limit")); err == nil && n > 0 && n <= 500 {
		vq.Limit = n
	}
	if q.Get("exploited") == "1" {
		ids, err := s.exploitedIDs(r.Context())
		if err != nil {
			s.securityFailed(w, err)
			return
		}
		if ids == nil {
			ids = []string{} // no catalogue loaded: nothing is known to be exploited
		}
		vq.IDs = ids
	}
	byPriority := q.Get("sort") != "severity"
	limit := vq.Limit
	if byPriority {
		vq.Limit = 500 // rank locally among the most severe ones
	}
	list, total, err := s.opt.Security.Vulnerabilities(r.Context(), vq)
	if err != nil {
		s.securityFailed(w, err)
		return
	}
	out := make([]vulnRow, 0, len(list))
	for _, v := range list {
		v.Score = math.Round(v.Score*10) / 10
		refs := []agentRef{}
		for i, a := range v.Agents {
			if sc.allowed(v.AgentIDs[i]) {
				refs = append(refs, sc.ref(v.AgentIDs[i], a))
			}
		}
		out = append(out, vulnRow{Vulnerability: v, Systems: refs, Intel: s.opt.ThreatIntel.Lookup(v.ID), Fix: s.debianFixes(v)})
	}
	if byPriority {
		sort.SliceStable(out, func(i, j int) bool { return priorityLess(out[i], out[j]) })
		if len(out) > limit {
			out = out[:limit]
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"vulnerabilities": out, "total": total, "intel": s.opt.ThreatIntel.Status()})
}

// GET /api/v1/hosts/{id}/security – Wazuh agent, vulnerabilities and recent events of one system.
func (s *Server) hostSecurity(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	host, err := s.opt.Store.HostByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !requestScope(r).allows(host.Tenant)) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	if s.opt.Security == nil || !s.opt.Security.Available() {
		writeJSON(w, http.StatusOK, map[string]any{"available": false})
		return
	}
	if is, err := s.loadIntegrations(r.Context()); err != nil || !is.Wazuh.Enabled {
		writeJSON(w, http.StatusOK, map[string]any{"available": false})
		return
	}
	ctx := r.Context()
	sc, err := s.securityScope(r)
	if err != nil {
		s.scopeFailed(w, err)
		return
	}
	// only the agents of the system's own tenant – a system of the same name elsewhere is a different machine
	ids := sc.bind.IDs(func(t string) bool { return t == host.Tenant }, host.Host)
	now := time.Now()
	var (
		vulns  []security.VulnCounts
		stats  security.EventStats
		recent []security.Event
		errs   [3]error
	)
	q := security.EventQuery{AgentIDs: ids, From: now.Add(-24 * time.Hour), To: now}
	rq := q
	rq.MinLevel, rq.Limit = 7, 5
	runAll(
		func() { vulns, errs[0] = s.opt.Security.VulnSummary(ctx, ids) },
		func() { stats, errs[1] = s.opt.Security.Stats(ctx, q, time.Hour) },
		func() { recent, _, errs[2] = s.opt.Security.Events(ctx, rq) },
	)
	for _, e := range errs {
		if e != nil {
			s.securityFailed(w, e)
			return
		}
	}
	// a reinstalled system may have left an old agent behind: prefer the active one
	var agent *security.Agent
	for _, a := range sc.bind.Agents() {
		if slices.Contains(ids, a.ID) && (agent == nil || a.Status == "active") {
			agent = &a
		}
	}
	counts := map[string]int{}
	for _, v := range vulns {
		for k, n := range v.Counts {
			counts[k] += n
		}
	}
	var exploited []string
	if cves, err := s.exploitedIDs(ctx); err == nil && len(cves) > 0 {
		if list, _, err := s.opt.Security.Vulnerabilities(ctx, security.VulnQuery{AgentIDs: ids, IDs: cves, Limit: 100}); err == nil {
			for _, v := range list {
				exploited = append(exploited, v.ID)
			}
		}
	}
	lc, err := s.lifecycleRows(ctx, sc, ids)
	if err != nil {
		s.log.Warn("software lifecycle", "err", err)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"available": true,
		"agent":     agent,
		"vulns":     counts,
		"events":    stats.BySeverity,
		"recent":    recent,
		"exploited": exploited,
		"lifecycle": lc,
	})
}
