// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"ironwatch/internal/alerting"
	"ironwatch/internal/lifecycle"
	"ironwatch/internal/posture"
	"ironwatch/internal/security"
	"ironwatch/internal/store"
)

// postureTTL: the score is computed for all tenants at once and reused this long (it reads every agent's
// configuration audit from the Wazuh API).
const postureTTL = 5 * time.Minute

// postureData is the security score of all tenants. Handlers filter it by the user's tenants before answering:
// a tenant's score depends only on its own systems, so computing all at once leaks nothing between tenants.
type postureData struct {
	at       time.Time
	tenants  map[string]posture.Tenant
	coverage map[string]posture.Coverage
}

// deviceOS: systems with these "os" labels are devices polled by extensions, not servers that could run a security
// agent; the score leaves them out.
var deviceOS = map[string]bool{"network": true, "service": true}

// securityAlertKinds are the alert rules about security findings (counted when nobody acknowledged them).
var securityAlertKinds = map[string]bool{
	alerting.KindSecurityEvent: true, alerting.KindVulnExploited: true, alerting.KindSoftwareEOL: true, alerting.KindImageVuln: true,
}

// wazuhOn reports whether the security module is installed and switched on.
func (s *Server) wazuhOn(ctx context.Context) bool {
	if s.opt.Security == nil || !s.opt.Security.Available() {
		return false
	}
	is, err := s.loadIntegrations(ctx)
	return err == nil && is.Wazuh.Enabled
}

// posture returns the (cached) security score of all tenants.
func (s *Server) posture(ctx context.Context, fresh bool) (*postureData, error) {
	s.postureMu.Lock()
	defer s.postureMu.Unlock()
	if !fresh && s.postureCache != nil && time.Since(s.postureCache.at) < postureTTL {
		return s.postureCache, nil
	}
	d, err := s.computePosture(ctx)
	if err != nil {
		return nil, err
	}
	s.postureCache = d
	return d, nil
}

// computePosture collects the findings of all systems and scores them.
func (s *Server) computePosture(ctx context.Context) (*postureData, error) {
	now := time.Now()
	hosts, err := s.opt.Store.ListHosts(ctx)
	if err != nil {
		return nil, err
	}
	tenants, err := s.opt.Store.ListTenants(ctx)
	if err != nil {
		return nil, err
	}
	systems := map[string]*posture.System{} // tenant|lower-case host
	key := func(tenant, host string) string { return tenant + "|" + strings.ToLower(host) }
	wazuh := s.wazuhOn(ctx)
	intel := s.opt.ThreatIntel.Status()
	cov := posture.Coverage{Wazuh: wazuh, KEV: intel.KEVCount > 0, EPSS: intel.EPSSCount > 0, EOL: wazuh && s.lifecycleOn()}
	hostTenants := map[string][]string{}
	for _, h := range hosts {
		hostTenants[strings.ToLower(h.Host)] = append(hostTenants[strings.ToLower(h.Host)], h.Tenant)
		if deviceOS[h.OS] {
			continue
		}
		systems[key(h.Tenant, h.Host)] = &posture.System{Tenant: h.Tenant, Host: h.Host, HostID: h.ID, Wazuh: wazuh}
	}

	if wazuh {
		if err := s.wazuhFindings(ctx, now, hostTenants, systems, &cov); err != nil {
			return nil, err
		}
	}
	imageHosts, err := s.imageFindings(ctx, systems)
	if err != nil {
		return nil, err
	}

	alerts, err := s.opt.Store.OpenAlerts(ctx)
	if err != nil {
		return nil, err
	}
	for _, a := range alerts {
		if !securityAlertKinds[a.RuleKind] || a.AckedAt != nil || a.CausedBy != nil {
			continue
		}
		if sys := systems[key(a.Tenant, a.Host)]; sys != nil {
			sys.Alerts = append(sys.Alerts, posture.Alert{ID: a.ID, Kind: a.RuleKind, Subject: a.Subject})
		}
	}

	// group by tenant
	byTenant := map[string][]posture.System{}
	for _, t := range tenants {
		byTenant[t.Slug] = nil
	}
	keys := make([]string, 0, len(systems))
	for k := range systems {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		sys := systems[k]
		byTenant[sys.Tenant] = append(byTenant[sys.Tenant], *sys)
	}
	out := &postureData{at: now, tenants: map[string]posture.Tenant{}, coverage: map[string]posture.Coverage{}}
	w := posture.DefaultWeights()
	for tenant, list := range byTenant {
		if tenant == "" {
			continue
		}
		t := posture.Aggregate(tenant, list, w)
		c := cov
		c.Images = imageHosts[tenant]
		addLinks(&t)
		out.tenants[tenant] = t
		out.coverage[tenant] = c
	}
	return out, nil
}

// wazuhFindings adds the security module's findings to the systems. Agents are tied to tenants as everywhere
// (security.Binding); an agent of a tenant without an Ironwatch system of its name becomes a system of its own.
func (s *Server) wazuhFindings(ctx context.Context, now time.Time, hostTenants map[string][]string, systems map[string]*posture.System, cov *posture.Coverage) error {
	agents, err := s.opt.Security.Agents(ctx)
	if err != nil {
		return errWazuh{err}
	}
	bind := security.Bind(agents, hostTenants)
	sysOf := map[string]*posture.System{} // agent ID → system
	var bound []string
	for _, a := range agents {
		t := bind.Tenant(a.ID)
		if t == "" {
			continue // only administrators see agents without tenant; they belong to no tenant's score
		}
		k := t + "|" + strings.ToLower(a.Name)
		sys := systems[k]
		if sys == nil {
			sys = &posture.System{Tenant: t, Host: a.Name, Wazuh: true}
			systems[k] = sys
		}
		// a reinstalled system may have left an old agent behind: the active one counts
		if sys.Agent != "" && (sys.AgentStatus == "active" || a.Status != "active") {
			continue
		}
		if old := sys.Agent; old != "" {
			delete(sysOf, old)
			bound = slices.DeleteFunc(bound, func(id string) bool { return id == old })
		}
		sys.Agent, sys.AgentStatus = a.ID, a.Status
		sysOf[a.ID] = sys
		bound = append(bound, a.ID)
	}
	sort.Strings(bound)
	if len(bound) == 0 {
		return nil
	}
	// per tenant: the indexer lists at most 50 agents per CVE
	perTenant := map[string][]string{}
	for _, id := range bound {
		t := sysOf[id].Tenant
		perTenant[t] = append(perTenant[t], id)
	}
	tenantList := make([]string, 0, len(perTenant))
	for t := range perTenant {
		tenantList = append(tenantList, t)
	}
	sort.Strings(tenantList)
	perTenantVulns := func(q security.VulnQuery) ([]security.Vulnerability, error) {
		var out []security.Vulnerability
		for _, t := range tenantList {
			q.AgentIDs = perTenant[t]
			list, _, err := s.opt.Security.Vulnerabilities(ctx, q)
			if err != nil {
				return nil, err
			}
			out = append(out, list...)
		}
		return out, nil
	}

	var (
		vulns   []security.VulnCounts
		kev     []security.Vulnerability
		severe  []security.Vulnerability
		lc      []lifecycle.Item
		events  []security.RuleHits
		sca     []security.SCAResult
		errs    [5]error
		scaErr  error
		kevIDs  []string
		lcOn    = cov.EOL
		withKEV = cov.KEV
	)
	if withKEV {
		if kevIDs, err = s.exploitedIDs(ctx); err != nil {
			return errWazuh{err}
		}
	}
	runAll(
		func() { vulns, errs[0] = s.opt.Security.VulnSummary(ctx, bound) },
		func() {
			if len(kevIDs) > 0 {
				kev, errs[1] = perTenantVulns(security.VulnQuery{IDs: kevIDs, Limit: 500})
			}
		},
		func() {
			if cov.EPSS {
				severe, errs[2] = perTenantVulns(security.VulnQuery{Severities: []string{"critical", "high"}, Limit: 500})
			}
		},
		func() {
			if lcOn {
				lc, errs[3] = lifecycle.Evaluate(ctx, s.opt.Security, s.opt.ThreatIntel, bound, now)
			}
		},
		func() { events, errs[4] = s.opt.Security.Recent(ctx, 12, now.Add(-24*time.Hour)) },
		func() { sca, scaErr = s.opt.Security.SCA(ctx, bound) },
	)
	for _, e := range errs {
		if e != nil {
			return errWazuh{e}
		}
	}
	if scaErr != nil {
		s.log.Warn("configuration audit results", "err", scaErr)
	} else {
		cov.SCA = true
	}

	for _, v := range vulns {
		if sys := sysOf[v.AgentID]; sys != nil {
			sys.Critical += v.Counts["critical"]
			sys.High += v.Counts["high"]
		}
	}
	isKEV := map[string]bool{}
	for _, v := range kev {
		isKEV[v.ID] = true
		for _, a := range v.AgentIDs {
			if sys := sysOf[a]; sys != nil && !slices.Contains(sys.Exploited, v.ID) {
				sys.Exploited = append(sys.Exploited, v.ID)
			}
		}
	}
	for _, v := range severe {
		if isKEV[v.ID] || s.opt.ThreatIntel.Lookup(v.ID).EPSS < posture.EPSSThreshold {
			continue
		}
		for _, a := range v.AgentIDs {
			if sys := sysOf[a]; sys != nil && !slices.Contains(sys.Likely, v.ID) {
				sys.Likely = append(sys.Likely, v.ID)
			}
		}
	}
	for _, it := range lc {
		sys := sysOf[it.AgentID]
		if sys == nil || it.Lifecycle == nil {
			continue
		}
		switch {
		case it.Lifecycle.Status == "eol" && it.Kind == "os":
			sys.OSEOL = append(sys.OSEOL, it.Subject())
		case it.Lifecycle.Status == "eol":
			sys.SoftwareEOL = append(sys.SoftwareEOL, it.Subject())
		case it.Lifecycle.Status == "soon":
			sys.EOLSoon = append(sys.EOLSoon, it.Subject())
		}
	}
	for _, e := range events {
		sys := sysOf[e.AgentID]
		if sys == nil {
			continue
		}
		label := e.Description
		if label == "" {
			label = "rule " + e.RuleID
		}
		if e.Level >= 15 {
			sys.EventsCritical = append(sys.EventsCritical, label)
		} else if e.Level >= 12 {
			sys.EventsHigh = append(sys.EventsHigh, label)
		}
	}
	for _, p := range sca {
		if sys := sysOf[p.AgentID]; sys != nil {
			sys.SCA = append(sys.SCA, posture.SCAPolicy{ID: p.PolicyID, Name: p.Name, Pass: p.Pass, Fail: p.Fail, Score: p.Score})
		}
	}
	return nil
}

// imageFindings adds exploited and critical vulnerabilities of images used by running containers. It returns the
// tenants with at least one system that scans its images.
func (s *Server) imageFindings(ctx context.Context, systems map[string]*posture.System) (map[string]bool, error) {
	statuses, err := s.opt.Store.ImageHostStatuses(ctx)
	if err != nil {
		return nil, err
	}
	scanning := map[string]bool{}
	for _, st := range statuses {
		if st.Status == "ok" {
			scanning[st.Tenant] = true
		}
	}
	if len(scanning) == 0 {
		return scanning, nil
	}
	var kev []string
	if s.opt.ThreatIntel.Status().KEVCount > 0 {
		all, err := s.opt.Store.ImageCVEs(ctx)
		if err != nil {
			return nil, err
		}
		kev = s.opt.ThreatIntel.Exploited(all)
	}
	add := func(f store.ImageFinding, exploited bool) {
		sys := systems[f.Image.Tenant+"|"+strings.ToLower(f.Image.Host)]
		if sys == nil {
			return
		}
		list := &sys.ImageCritical
		if exploited {
			list = &sys.ImageExploited
		}
		if !slices.Contains(*list, f.CVE) {
			*list = append(*list, f.CVE)
		}
	}
	if len(kev) > 0 {
		list, _, err := s.opt.Store.ImageFindings(ctx, store.ImageFindingQuery{CVEs: kev, RunningOnly: true, BySeverity: true, Limit: 20000})
		if err != nil {
			return nil, err
		}
		for _, f := range list {
			add(f, true)
		}
	}
	list, _, err := s.opt.Store.ImageFindings(ctx, store.ImageFindingQuery{Severities: []string{"critical"}, RunningOnly: true, BySeverity: true, Limit: 20000})
	if err != nil {
		return nil, err
	}
	for _, f := range list {
		if !slices.Contains(kev, f.CVE) {
			add(f, false)
		}
	}
	return scanning, nil
}

// addLinks points each deduction to the web UI page that lists its findings.
func addLinks(t *posture.Tenant) {
	for i := range t.Systems {
		r := &t.Systems[i]
		for j := range r.Deductions {
			r.Deductions[j].Link = deductionLink(r.Deductions[j].Category, r.Host, r.HostID)
		}
	}
	for j := range t.Deductions {
		t.Deductions[j].Link = deductionLink(t.Deductions[j].Category, "", 0)
	}
}

func deductionLink(cat, host string, hostID int64) string {
	hostPage := ""
	if hostID > 0 {
		hostPage = "/hosts/" + strconv.FormatInt(hostID, 10)
	}
	withHost := func(base string) string {
		if host == "" {
			return base
		}
		sep := "?"
		if strings.Contains(base, "?") {
			sep = "&"
		}
		return base + sep + "host=" + url.QueryEscape(host)
	}
	switch cat {
	case posture.CatNoAgent:
		return hostPage
	case posture.CatAgentInactive, posture.CatEventsCritical, posture.CatEventsHigh:
		return "/security"
	case posture.CatExploited:
		return withHost("/security?exploited=1")
	case posture.CatCritical, posture.CatHigh, posture.CatLikely:
		return withHost("/security")
	case posture.CatImageExploited, posture.CatImageCritical:
		if hostPage != "" {
			return hostPage
		}
		return "/security"
	case posture.CatOSEOL, posture.CatSoftwareEOL, posture.CatEOLSoon:
		return "/security?lifecycle=1"
	case posture.CatAlerts:
		return "/alerts"
	}
	return ""
}

// postureFor answers with the visible tenants' scores; tenant = the requested one ("" = the first visible one).
func (s *Server) postureFor(w http.ResponseWriter, r *http.Request) (*postureData, []string, string, bool) {
	d, err := s.posture(r.Context(), false)
	if err != nil {
		var we errWazuh
		if errors.As(err, &we) {
			s.securityFailed(w, err)
		} else {
			s.internalError(w, err)
		}
		return nil, nil, "", false
	}
	sc := requestScope(r)
	visible := []string{}
	for t := range d.tenants {
		if sc.allows(t) {
			visible = append(visible, t)
		}
	}
	sort.Strings(visible)
	tenant := strings.TrimSpace(r.URL.Query().Get("tenant"))
	if tenant == "" && len(visible) > 0 {
		tenant = visible[0]
	}
	if tenant != "" && !slices.Contains(visible, tenant) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return nil, nil, "", false
	}
	return d, visible, tenant, true
}

// GET /api/v1/security/score?tenant=&host= – the score of all visible tenants and, for one tenant (default: the
// first), its systems with their deductions; with host only that system.
func (s *Server) securityScore(w http.ResponseWriter, r *http.Request) {
	d, visible, tenant, ok := s.postureFor(w, r)
	if !ok {
		return
	}
	type summary struct {
		Tenant  string `json:"tenant"`
		Score   *int   `json:"score"`
		Systems int    `json:"systems"`
	}
	sums := make([]summary, 0, len(visible))
	for _, t := range visible {
		sums = append(sums, summary{Tenant: t, Score: d.tenants[t].Score, Systems: len(d.tenants[t].Systems)})
	}
	resp := map[string]any{
		"tenants":    sums,
		"computedAt": d.at,
		"weights":    posture.DefaultWeights(),
		"epss":       posture.EPSSThreshold,
	}
	if tenant != "" {
		t := d.tenants[tenant]
		if host := strings.TrimSpace(r.URL.Query().Get("host")); host != "" {
			t.Systems = slices.DeleteFunc(slices.Clone(t.Systems), func(x posture.Result) bool { return !strings.EqualFold(x.Host, host) })
			if len(t.Systems) == 0 {
				apiError(w, http.StatusNotFound, "not_found", "")
				return
			}
		}
		resp["tenant"] = t
		resp["coverage"] = d.coverage[tenant]
	}
	writeJSON(w, http.StatusOK, resp)
}

// GET /api/v1/security/score/history?tenant=&host=&days=90 – daily snapshots of a tenant's (or a system's) score.
func (s *Server) securityScoreHistory(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	tenant := strings.TrimSpace(q.Get("tenant"))
	if tenant == "" || !requestScope(r).allows(tenant) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	days := 90
	if n, err := strconv.Atoi(q.Get("days")); err == nil && n > 0 && n <= snapshotDays {
		days = n
	}
	since := time.Now().UTC().AddDate(0, 0, -days+1)
	list, err := s.opt.Store.ScoreHistory(r.Context(), tenant, strings.TrimSpace(q.Get("host")), since)
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"snapshots": list})
}

// GET /api/v1/security/compliance?tenant= – the controls of the frameworks in posture/controls.yaml with the state
// of the Ironwatch data mapped to them.
func (s *Server) securityCompliance(w http.ResponseWriter, r *http.Request) {
	d, visible, tenant, ok := s.postureFor(w, r)
	if !ok {
		return
	}
	if tenant == "" {
		writeJSON(w, http.StatusOK, map[string]any{"tenants": visible, "frameworks": []posture.Framework{}})
		return
	}
	fws, err := posture.Compliance(d.tenants[tenant], d.coverage[tenant])
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tenants": visible, "tenant": tenant, "coverage": d.coverage[tenant], "frameworks": fws})
}

// snapshotDays: snapshots are kept two years.
const snapshotDays = 730

// SnapshotScores stores today's score of every tenant and system unless it is already stored.
func (s *Server) SnapshotScores(ctx context.Context, now time.Time) error {
	day := now.UTC()
	if ok, err := s.opt.Store.HasScoreSnapshots(ctx, day); err != nil || ok {
		return err
	}
	d, err := s.posture(ctx, true)
	if err != nil {
		return err
	}
	var snaps []store.ScoreSnapshot
	for _, t := range d.tenants {
		if t.Score == nil {
			continue
		}
		snaps = append(snaps, store.ScoreSnapshot{Tenant: t.Tenant, Score: *t.Score, Systems: len(t.Systems), Deductions: points(t.Deductions)})
		for _, sys := range t.Systems {
			snaps = append(snaps, store.ScoreSnapshot{Tenant: t.Tenant, Host: sys.Host, Score: sys.Score, Deductions: points(sys.Deductions)})
		}
	}
	if err := s.opt.Store.SaveScoreSnapshots(ctx, day, snaps); err != nil {
		return err
	}
	_, err = s.opt.Store.PurgeScoreSnapshots(ctx, day.AddDate(0, 0, -snapshotDays))
	return err
}

func points(ds []posture.Deduction) map[string]float64 {
	m := make(map[string]float64, len(ds))
	for _, d := range ds {
		m[d.Category] = d.Points
	}
	return m
}

// RunScoreSnapshots takes the daily snapshot a few minutes after the start (once Wazuh answers) and then checks
// every hour whether the day's snapshot is still missing.
func (s *Server) RunScoreSnapshots(ctx context.Context) {
	timer := time.NewTimer(5 * time.Minute)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if err := s.SnapshotScores(ctx, time.Now()); err != nil && ctx.Err() == nil {
			s.log.Warn("security score snapshot failed", "err", err)
		}
		timer.Reset(time.Hour)
	}
}
