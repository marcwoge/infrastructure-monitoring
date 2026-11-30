// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"context"
	"errors"
	"fmt"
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

const (
	// postureTTL: the score is computed for all tenants at once and reused this long (it reads every agent's
	// configuration audit from the Wazuh API). An older score is served while a new one is computed.
	postureTTL = 5 * time.Minute
	// postureTimeout bounds one computation; it runs detached from the request that started it.
	postureTimeout = 3 * time.Minute
)

// postureData is the security score of all tenants. Handlers filter it by the user's tenants before answering:
// a tenant's score depends only on its own systems, so computing all at once leaks nothing between tenants.
type postureData struct {
	at       time.Time
	tenants  map[string]posture.Tenant
	coverage map[string]posture.Coverage
	// partial: a source answered only in part or a query hit its size limit (Coverage.Partial/Incomplete); such a
	// score is shown (marked) but never stored as the day's snapshot
	partial bool
}

// deviceOS: systems with these "os" labels are devices polled by extensions, not servers that could run a security
// agent; the score leaves them out.
var deviceOS = map[string]bool{"network": true, "service": true}

// securityAlertKinds are the alert rules about security findings (counted when nobody acknowledged them).
var securityAlertKinds = map[string]bool{
	alerting.KindSecurityEvent: true, alerting.KindVulnExploited: true, alerting.KindSoftwareEOL: true, alerting.KindImageVuln: true,
	alerting.KindFirmwareVuln: true,
	alerting.KindNetworkVuln:  true,
}

// wazuhOn reports whether the security module is installed and switched on.
func (s *Server) wazuhOn(ctx context.Context) (bool, error) {
	if s.opt.Security == nil || !s.opt.Security.Available() {
		return false, nil
	}
	is, err := s.loadIntegrations(ctx)
	if err != nil {
		return false, err
	}
	return is.Wazuh.Enabled, nil
}

// posture returns the security score of all tenants. A score younger than postureTTL is returned at once; an
// older one too, while a new one is computed in the background. Without any (or with fresh set) the caller waits
// for the computation – one at a time, shared by all callers, with its own context: a caller that gives up does
// not cancel it.
func (s *Server) posture(ctx context.Context, fresh bool) (*postureData, error) {
	s.postureMu.Lock()
	cached := s.postureCache
	if !fresh && cached != nil && time.Since(cached.at) < postureTTL {
		s.postureMu.Unlock()
		return cached, nil
	}
	run := s.postureRun
	if run == nil {
		run = make(chan struct{})
		s.postureRun = run
		go s.refreshPosture(run)
	}
	s.postureMu.Unlock()
	if !fresh && cached != nil {
		return cached, nil
	}
	select {
	case <-run:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	s.postureMu.Lock()
	defer s.postureMu.Unlock()
	if s.postureErr != nil {
		return nil, s.postureErr
	}
	return s.postureCache, nil
}

// refreshPosture computes the score and wakes the waiting callers. Whatever happens – also a panic, which becomes
// the computation's error – the run is marked finished, so no caller waits forever.
func (s *Server) refreshPosture(done chan struct{}) {
	var (
		d   *postureData
		err error
	)
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("security score computation panicked: %v", p)
			d = nil
		}
		if err != nil {
			s.log.Warn("security score not computed", "err", err)
		}
		s.postureMu.Lock()
		s.postureErr = err
		if err == nil && d != nil {
			s.postureCache = d
		}
		s.postureRun = nil
		s.postureMu.Unlock()
		close(done)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), postureTimeout)
	defer cancel()
	d, err = s.computeHook(ctx)
}

func (s *Server) computeHook(ctx context.Context) (*postureData, error) {
	if s.postureCompute != nil {
		return s.postureCompute(ctx)
	}
	return s.computePosture(ctx)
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
	wazuh, err := s.wazuhOn(ctx)
	if err != nil {
		return nil, err
	}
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
	imageTenants, err := s.imageFindings(ctx, systems)
	if err != nil {
		return nil, err
	}
	firmwareTenants, err := s.firmwareFindings(ctx, systems, hosts)
	if err != nil {
		return nil, err
	}
	networkTenants, err := s.networkFindings(ctx, systems)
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
	out := &postureData{at: now, tenants: map[string]posture.Tenant{}, coverage: map[string]posture.Coverage{}, partial: cov.Partial || cov.Incomplete}
	w := posture.DefaultWeights()
	for tenant, list := range byTenant {
		if tenant == "" {
			continue
		}
		t := posture.Aggregate(tenant, list, w)
		c := cov
		c.Images = imageTenants[tenant]
		c.Firmware = firmwareTenants[tenant]
		c.Network = networkTenants[tenant]
		addLinks(&t)
		out.tenants[tenant] = t
		out.coverage[tenant] = c
	}
	return out, nil
}

// wazuhFindings adds the security module's findings to the systems. Agents are tied to tenants as everywhere
// (security.Binding); an agent of a tenant without an Ironwatch system of its name becomes a system of its own.
// Errors of the security module fail the whole computation; only configuration audits that cannot be read for
// some agents leave a partial score (cov.Partial).
func (s *Server) wazuhFindings(ctx context.Context, now time.Time, hostTenants map[string][]string, systems map[string]*posture.System, cov *posture.Coverage) error {
	agents, err := s.opt.Security.Agents(ctx)
	if err != nil {
		return errWazuh{err}
	}
	bind := security.Bind(agents, hostTenants)
	sysOf := map[string]*posture.System{} // agent ID → system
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
		delete(sysOf, sys.Agent)
		sys.Agent, sys.AgentStatus = a.ID, a.Status
		sysOf[a.ID] = sys
	}
	bound := make([]string, 0, len(sysOf))
	var connected []string // agents that ever reported: only they can have audit results
	for id, sys := range sysOf {
		bound = append(bound, id)
		if sys.AgentStatus == "active" || sys.AgentStatus == "disconnected" {
			connected = append(connected, id)
		}
	}
	sort.Strings(bound)
	sort.Strings(connected)
	if len(bound) == 0 {
		return nil
	}

	// the CVEs that count whatever their severity: exploited (KEV) and likely to be (EPSS)
	var kev, likely []string
	if cov.KEV || cov.EPSS {
		all, err := s.opt.Security.CVEs(ctx)
		if err != nil {
			return errWazuh{err}
		}
		if security.CVEsTruncated(all) {
			cov.Incomplete = true
		}
		kev = s.opt.ThreatIntel.Exploited(all)
		if cov.EPSS {
			for _, c := range all {
				if !slices.Contains(kev, c) && s.opt.ThreatIntel.Lookup(c).EPSS >= posture.EPSSThreshold {
					likely = append(likely, c)
				}
			}
		}
	}
	isKEV := map[string]bool{}
	for _, c := range kev {
		isKEV[c] = true
	}

	var (
		vulns    []security.AgentVuln
		complete bool
		lc       []lifecycle.Item
		events   []security.RuleHits
		sca      []security.SCAResult
		errs     [3]error
		scaErr   error
	)
	runAll(
		func() {
			vulns, complete, errs[0] = s.opt.Security.AgentVulns(ctx, bound, []string{"critical", "high"}, append(slices.Clone(kev), likely...))
		},
		func() {
			if cov.EOL {
				lc, errs[1] = lifecycle.Evaluate(ctx, s.opt.Security, s.opt.ThreatIntel, bound, now)
			}
		},
		func() { events, errs[2] = s.opt.Security.Recent(ctx, 12, now.Add(-24*time.Hour)) },
		func() { sca, scaErr = s.opt.Security.SCA(ctx, connected) },
	)
	for _, e := range errs {
		if e != nil {
			return errWazuh{e}
		}
	}
	if !complete {
		cov.Incomplete = true
	}
	cov.SCA = true
	if scaErr != nil {
		s.log.Warn("configuration audit results", "err", scaErr)
		cov.Partial = true
		if sca == nil {
			cov.SCA = false
		}
	}

	for _, v := range vulns {
		if sys := sysOf[v.AgentID]; sys != nil {
			sys.Classify(v.CVE, v.Severity, isKEV[v.CVE], s.opt.ThreatIntel.Lookup(v.CVE).EPSS)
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

// imageFindings adds exploited and critical vulnerabilities of images used by running containers (all of them:
// the database query has no limit). It returns the tenants with at least one system that scans its images.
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
	list, err := s.opt.Store.RunningImageCVEs(ctx, []string{"critical"}, kev)
	if err != nil {
		return nil, err
	}
	for _, f := range list {
		sys := systems[f.Tenant+"|"+strings.ToLower(f.Host)]
		if sys == nil {
			continue
		}
		if slices.Contains(kev, f.CVE) {
			sys.ImageExploited = append(sys.ImageExploited, f.CVE)
		} else {
			sys.ImageCritical = append(sys.ImageCritical, f.CVE)
		}
	}
	return scanning, nil
}

// firmwareFindings adds exploited and critical vulnerabilities of device firmware (certain findings of currently
// reported components, each CVE once per system). Devices are otherwise not scored: those with assessed firmware are
// added as systems of their own. It returns the tenants with at least one such device.
func (s *Server) firmwareFindings(ctx context.Context, systems map[string]*posture.System, hosts []store.HostRecord) (map[string]bool, error) {
	assessed, err := s.opt.Store.FirmwareAssessedSystems(ctx)
	if err != nil {
		return nil, err
	}
	tenants := map[string]bool{}
	if len(assessed) == 0 {
		return tenants, nil
	}
	ids := map[string]store.HostRecord{}
	for _, h := range hosts {
		ids[h.Tenant+"|"+strings.ToLower(h.Host)] = h
	}
	for _, a := range assessed {
		k := a[0] + "|" + strings.ToLower(a[1])
		h, ok := ids[k]
		if !ok {
			continue // not (or no longer) a system
		}
		tenants[a[0]] = true
		if systems[k] == nil {
			systems[k] = &posture.System{Tenant: h.Tenant, Host: h.Host, HostID: h.ID}
		}
	}
	var kev []string
	if s.opt.ThreatIntel.Status().KEVCount > 0 {
		all, err := s.opt.Store.FirmwareCVEs(ctx)
		if err != nil {
			return nil, err
		}
		kev = s.opt.ThreatIntel.Exploited(all)
	}
	list, err := s.opt.Store.FirmwareSystemCVEs(ctx, []string{"critical"}, kev)
	if err != nil {
		return nil, err
	}
	for _, f := range list {
		sys := systems[f.Tenant+"|"+strings.ToLower(f.Host)]
		if sys == nil {
			continue
		}
		if slices.Contains(kev, f.CVE) {
			sys.FirmwareExploited = append(sys.FirmwareExploited, f.CVE)
		} else {
			sys.FirmwareCritical = append(sys.FirmwareCritical, f.CVE)
		}
	}
	return tenants, nil
}

// networkFindings adds the Greenbone findings on agent hosts to their vulnerabilities, classified like the security
// module's (each CVE once per system, also when Wazuh reports it too; a finding without CVE by its name; disabled
// connections do not count). It returns the tenants covered by an enabled connection that imported successfully.
func (s *Server) networkFindings(ctx context.Context, systems map[string]*posture.System) (map[string]bool, error) {
	covered, err := s.opt.Store.GreenboneCoveredTenants(ctx)
	if err != nil || len(covered) == 0 {
		return covered, err
	}
	list, err := s.opt.Store.GreenboneHostFindings(ctx)
	if err != nil {
		return nil, err
	}
	for _, f := range list {
		sys := systems[f.Tenant+"|"+strings.ToLower(f.Host)]
		if sys == nil {
			continue
		}
		if len(f.CVEs) == 0 {
			sys.Classify(f.Name, f.Severity, false, 0)
			continue
		}
		for _, c := range f.CVEs {
			in := s.opt.ThreatIntel.Lookup(c)
			sys.Classify(c, f.Severity, in.KEV, in.EPSS)
		}
	}
	return covered, nil
}

// addLinks points each deduction to the web UI page that lists its findings.
func addLinks(t *posture.Tenant) {
	for i := range t.Systems {
		r := &t.Systems[i]
		for j := range r.Deductions {
			r.Deductions[j].Link = deductionLink(r.Deductions[j].Category, t.Tenant, r.Host, r.HostID)
		}
	}
	for j := range t.Deductions {
		t.Deductions[j].Link = deductionLink(t.Deductions[j].Category, t.Tenant, "", 0)
	}
}

// deductionLink returns the UI route listing a deduction's findings. Host names repeat across tenants, so lists
// filtered by system name also carry the tenant.
func deductionLink(cat, tenant, host string, hostID int64) string {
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
		return base + sep + "tenant=" + url.QueryEscape(tenant) + "&host=" + url.QueryEscape(host)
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
	case posture.CatImageExploited, posture.CatImageCritical, posture.CatFirmwareExploited, posture.CatFirmwareCritical:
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
		switch {
		case errors.As(err, &we):
			s.securityFailed(w, err)
		case r.Context().Err() != nil:
			// the client went away
		default:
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

// GET /api/v1/security/score/history?tenant=&host=&days=90 – daily snapshots (UTC days) of a tenant's (or a
// system's) score; days is clamped to the retention.
func (s *Server) securityScoreHistory(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	tenant := strings.TrimSpace(q.Get("tenant"))
	if tenant == "" || !requestScope(r).allows(tenant) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	days := 90
	if n, err := strconv.Atoi(q.Get("days")); err == nil && n > 0 {
		days = min(n, snapshotDays)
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

// errPartialScore: the day's snapshot waits for a score computed from complete data.
var errPartialScore = errors.New("security score computed from partial data; snapshot postponed")

// SnapshotScores stores today's (UTC) score of every tenant and system unless it is already stored. A score
// computed from partial data is not stored: RunScoreSnapshots tries again an hour later.
func (s *Server) SnapshotScores(ctx context.Context, now time.Time) error {
	day := now.UTC()
	if ok, err := s.opt.Store.HasScoreSnapshots(ctx, day); err != nil || ok {
		return err
	}
	d, err := s.posture(ctx, true)
	if err != nil {
		return err
	}
	if d.partial {
		return errPartialScore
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
		return fmt.Errorf("save score snapshots: %w", err)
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
// every hour whether the day's snapshot is still missing (also after a failed or partial computation).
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
			s.log.Warn("security score snapshot not taken", "err", err)
		}
		timer.Reset(time.Hour)
	}
}
