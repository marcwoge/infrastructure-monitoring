// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"ironwatch/internal/agentcfg"
	"ironwatch/internal/alerting"
	"ironwatch/internal/greenbone"
	"ironwatch/internal/store"
	"ironwatch/internal/threatintel"
)

// Network vulnerability scans from Greenbone / OpenVAS. Administrators configure connections to an existing gvmd;
// the core (connections without collector) or the runner of a site collector (POST /agent/greenbone/claim and
// /agent/greenbone/report) reads the last report of each scan task over GMP. The results are matched to the
// monitored systems by address and host name and shown in the security view, scoped to the user's tenants.

const (
	// maxGreenboneReport caps a runner's report (JSON of up to greenbone.MaxResults results)
	maxGreenboneReport = 96 << 20
	// greenboneTick: how often the core looks for due fetches; greenboneRematch: how often findings are matched
	// to the systems again (systems added or removed)
	greenboneTick    = time.Minute
	greenboneRematch = 5 * time.Minute
)

// greenboneCredentials is the sealed secret of a connection.
type greenboneCredentials struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// greenboneConnectionView is a connection for administrators (credentials never leave the server; the user name is
// shown).
type greenboneConnectionView struct {
	store.GreenboneConnection
	Username string `json:"username"`
}

func (s *Server) greenboneCredentials(g store.GreenboneConnection) (greenboneCredentials, error) {
	var c greenboneCredentials
	raw, err := s.openSecret(store.TableGreenbone, g.ID, g.Secret)
	if err != nil || raw == nil {
		return c, err
	}
	return c, json.Unmarshal(raw, &c)
}

// greenboneVisible: tenant-scoped administrators see the connections of their tenants, connections for all tenants
// only administrators of all tenants.
func greenboneVisible(sc scope, g store.GreenboneConnection) bool {
	if g.Tenant == "" {
		return sc.all
	}
	return sc.allows(g.Tenant)
}

func (s *Server) listGreenbone(w http.ResponseWriter, r *http.Request) {
	conns, err := s.opt.Store.ListGreenboneConnections(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	sc := requestScope(r)
	out := []greenboneConnectionView{}
	for _, g := range conns {
		if !greenboneVisible(sc, g) {
			continue
		}
		v := greenboneConnectionView{GreenboneConnection: g}
		if c, err := s.greenboneCredentials(g); err == nil {
			v.Username = c.Username
		} else {
			s.log.Warn("greenbone credentials not decrypted", "connection", g.ID, "err", err)
		}
		out = append(out, v)
	}
	agents, err := s.opt.Store.ListAgents(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	collectors := []discoveryCollector{}
	for _, a := range agents {
		// the central collector has no runner (it is the stack's Alloy), so it cannot sweep or read
		if a.Kind == agentcfg.KindCollector && a.Tenant != agentcfg.CentralTenant && sc.allows(a.Tenant) {
			collectors = append(collectors, discoveryCollector{Tenant: a.Tenant, Collector: a.AgentID, Site: a.Site, Version: a.Version})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"connections": out, "collectors": collectors,
		"defaults": map[string]any{"port": greenbone.DefaultPort, "minQod": greenbone.DefaultMinQoD, "intervalMinutes": greenbone.DefaultIntervalMinutes},
	})
}

type greenboneInput struct {
	Name      string `json:"name"`
	Tenant    string `json:"tenant"` // slug, "" = all tenants
	Collector string `json:"collector"`
	Address   string `json:"address"`
	// VerifyTLS: nil = on
	VerifyTLS *bool  `json:"verifyTls"`
	CA        string `json:"ca"`
	Username  string `json:"username"`
	// Password: "" keeps the stored one
	Password        string `json:"password"`
	TaskFilter      string `json:"taskFilter"`
	MinQoD          *int   `json:"minQod"`
	IntervalMinutes int    `json:"intervalMinutes"`
	Enabled         bool   `json:"enabled"`
}

var greenboneNamePattern = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N} ._()/-]{0,79}$`)

func (s *Server) saveGreenbone(w http.ResponseWriter, r *http.Request) {
	var id int64
	if r.Method == http.MethodPut {
		var ok bool
		if id, ok = pathID(w, r); !ok {
			return
		}
	}
	var req greenboneInput
	if !decodeJSON(w, r, &req) {
		return
	}
	ctx := r.Context()
	sc := requestScope(r)
	var existing store.GreenboneConnection
	var creds greenboneCredentials
	if id != 0 {
		var err error
		existing, err = s.opt.Store.GreenboneConnectionByID(ctx, id)
		if errors.Is(err, store.ErrNotFound) || (err == nil && !greenboneVisible(sc, existing)) {
			apiError(w, http.StatusNotFound, "not_found", "")
			return
		}
		if err != nil {
			s.internalError(w, err)
			return
		}
		// a connection stays with its tenant and reader
		req.Tenant, req.Collector = existing.Tenant, existing.Collector
		if creds, err = s.greenboneCredentials(existing); err != nil {
			s.log.Warn("greenbone credentials not decrypted", "connection", id, "err", err)
		}
	}
	req.Name = strings.TrimSpace(req.Name)
	if !greenboneNamePattern.MatchString(req.Name) {
		fieldError(w, "name", "1 to 80 letters, digits, spaces and . _ ( ) / -")
		return
	}
	var tenantID *int64
	if req.Tenant == "" {
		if !sc.all {
			fieldError(w, "tenant", "choose a tenant")
			return
		}
	} else {
		if !sc.allows(req.Tenant) {
			fieldError(w, "tenant", "no such tenant")
			return
		}
		tenants, err := s.opt.Store.ListTenants(ctx)
		if err != nil {
			s.internalError(w, err)
			return
		}
		for _, t := range tenants {
			if t.Slug == req.Tenant {
				tenantID = &t.ID
			}
		}
		if tenantID == nil {
			fieldError(w, "tenant", "no such tenant")
			return
		}
	}
	if id == 0 && req.Collector != "" {
		if req.Tenant == "" {
			fieldError(w, "tenant", "a site collector belongs to a tenant")
			return
		}
		if req.Tenant == agentcfg.CentralTenant {
			fieldError(w, "collector", "the central collector has no runner; let the core connect instead")
			return
		}
		agent, err := s.opt.Store.AgentByName(ctx, req.Tenant, req.Collector)
		if errors.Is(err, store.ErrNotFound) || (err == nil && agent.Kind != agentcfg.KindCollector) {
			fieldError(w, "collector", "no such site collector for this tenant")
			return
		}
		if err != nil {
			s.internalError(w, err)
			return
		}
	}
	req.Address = strings.TrimSpace(req.Address)
	verify := req.VerifyTLS == nil || *req.VerifyTLS
	if req.MinQoD == nil {
		q := greenbone.DefaultMinQoD
		req.MinQoD = &q
	}
	req.TaskFilter = strings.TrimSpace(req.TaskFilter)
	job := greenbone.Job{Address: req.Address, MinQoD: *req.MinQoD, TaskFilter: req.TaskFilter, VerifyTLS: verify, CA: req.CA}
	if field, err := greenbone.CheckJob(job); err != nil {
		fieldError(w, field, err.Error())
		return
	}
	if strings.HasPrefix(req.Address, "/") && req.Collector == "" {
		fieldError(w, "address", "the unix socket can only be read by a site collector on the Greenbone host; use host:port")
		return
	}
	if req.CA = strings.TrimSpace(req.CA); len(req.CA) > 32<<10 {
		fieldError(w, "ca", "too long")
		return
	}
	if req.CA != "" && !strings.Contains(req.CA, "-----BEGIN CERTIFICATE-----") {
		fieldError(w, "ca", "PEM certificate expected")
		return
	}
	if req.IntervalMinutes == 0 {
		req.IntervalMinutes = greenbone.DefaultIntervalMinutes
	}
	if req.IntervalMinutes < greenbone.MinIntervalMinutes || req.IntervalMinutes > greenbone.MaxIntervalMinutes {
		fieldError(w, "intervalMinutes", "between "+strconv.Itoa(greenbone.MinIntervalMinutes)+" and "+strconv.Itoa(greenbone.MaxIntervalMinutes)+" minutes")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || len(req.Username) > 200 {
		fieldError(w, "username", "required")
		return
	}
	if len(req.Password) > 1000 {
		fieldError(w, "password", "too long")
		return
	}
	var secret json.RawMessage
	switch {
	case req.Password != "":
		secret, _ = json.Marshal(greenboneCredentials{Username: req.Username, Password: req.Password})
	case id == 0 || creds.Password == "":
		fieldError(w, "password", "required")
		return
	case req.Address != existing.Address || (existing.VerifyTLS && !verify) || req.CA != existing.CA:
		// the stored password would go to another destination, or one checked less: enter it again
		secretRequired(w, "password")
		return
	case req.Username != creds.Username:
		secret, _ = json.Marshal(greenboneCredentials{Username: req.Username, Password: creds.Password})
	}
	g := store.GreenboneConnection{
		ID: id, Name: req.Name, TenantID: tenantID, Collector: req.Collector, Address: req.Address, VerifyTLS: verify, CA: req.CA,
		TaskFilter: req.TaskFilter, MinQoD: *req.MinQoD, IntervalMinutes: req.IntervalMinutes, Enabled: req.Enabled,
		SealSecret: s.sealFor(store.TableGreenbone, secret),
	}
	newID, err := s.opt.Store.SaveGreenboneConnection(ctx, g)
	if errors.Is(err, store.ErrConflict) {
		fieldError(w, "name", "already exists")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "greenbone.save", req.Name, map[string]any{
		"tenant": req.Tenant, "collector": req.Collector, "address": req.Address, "verifyTls": verify, "minQod": *req.MinQoD,
		"intervalMinutes": req.IntervalMinutes, "enabled": req.Enabled, "credentialsChanged": secret != nil,
	})
	writeJSON(w, http.StatusOK, map[string]int64{"id": newID})
}

// greenboneConnection loads the connection of the path for the request's user (404 outside the user's tenants).
func (s *Server) greenboneConnection(w http.ResponseWriter, r *http.Request) (store.GreenboneConnection, bool) {
	id, ok := pathID(w, r)
	if !ok {
		return store.GreenboneConnection{}, false
	}
	g, err := s.opt.Store.GreenboneConnectionByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !greenboneVisible(requestScope(r), g)) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return g, false
	}
	if err != nil {
		s.internalError(w, err)
		return g, false
	}
	return g, true
}

func (s *Server) deleteGreenbone(w http.ResponseWriter, r *http.Request) {
	g, ok := s.greenboneConnection(w, r)
	if !ok {
		return
	}
	if err := s.opt.Store.DeleteGreenboneConnection(r.Context(), g.ID); err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "greenbone.delete", g.Name, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) runGreenbone(w http.ResponseWriter, r *http.Request) {
	g, ok := s.greenboneConnection(w, r)
	if !ok {
		return
	}
	if err := s.opt.Store.RequestGreenboneRun(r.Context(), g.ID); err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "greenbone.run", g.Name, nil)
	w.WriteHeader(http.StatusNoContent)
}

// ---------- matching to the monitored systems ----------

type gbSystem struct {
	Tenant, Site, Kind, Name string
	ID                       int64
}

// gbIndex maps lower-case addresses and names to systems. Bare agent host names (no domain) are also indexed by
// "short:" + name: a scanned "web01.example.org" may be the agent "web01". Short names of devices and extension
// instances are not: their addresses are often names in other domains ("www" in "www.example.org" says nothing).
type gbIndex struct {
	keys map[string][]gbSystem
	// tenants: the number of tenants of the installation (with one, an address cannot belong to another tenant)
	tenants int
}

func newGBIndex(tenants int) gbIndex { return gbIndex{keys: map[string][]gbSystem{}, tenants: tenants} }

func (ix gbIndex) put(k string, sys gbSystem) {
	if !slices.Contains(ix.keys[k], sys) {
		ix.keys[k] = append(ix.keys[k], sys)
	}
}

func (ix gbIndex) add(sys gbSystem, value string) {
	h := strings.TrimSuffix(hostOf(value), ".")
	if h == "" {
		return
	}
	ix.put(h, sys)
	if sys.Kind == "host" && net.ParseIP(h) == nil && !strings.Contains(h, ".") {
		ix.put("short:"+h, sys)
	}
}

func (s *Server) greenboneIndex(ctx context.Context) (gbIndex, error) {
	tenants, err := s.opt.Store.ListTenants(ctx)
	if err != nil {
		return gbIndex{}, err
	}
	ix := newGBIndex(len(tenants))
	hosts, err := s.opt.Store.ListHosts(ctx)
	if err != nil {
		return gbIndex{}, err
	}
	for _, h := range hosts {
		ix.add(gbSystem{Tenant: h.Tenant, Site: h.Site, Kind: "host", Name: h.Host, ID: h.ID}, h.Host)
	}
	devices, err := s.opt.Store.ListDevices(ctx)
	if err != nil {
		return gbIndex{}, err
	}
	for _, d := range devices {
		ix.add(gbSystem{Tenant: d.TenantSlug, Site: d.Site, Kind: "device", Name: d.Name, ID: d.ID}, d.Address)
	}
	insts, err := s.opt.Store.ListExtensionInstances(ctx)
	if err != nil {
		return gbIndex{}, err
	}
	for _, i := range insts {
		for _, k := range addressSettings {
			ix.add(gbSystem{Tenant: i.TenantSlug, Site: i.Site, Kind: "extension", Name: i.Name, ID: i.ID}, i.Settings[k])
		}
	}
	return ix, nil
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// sharedRange: an address that many networks use (private, CGNAT, link-local, ULA): the same address in two tenants
// may be two different hosts.
func sharedRange(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return true
	}
	a = a.Unmap()
	return a.IsPrivate() || cgnat.Contains(a) || !a.IsGlobalUnicast()
}

// candidates are the systems under key k that the connection may see, those at the collector's site first.
func (ix gbIndex) candidates(k, connTenant, site string) []gbSystem {
	var cands []gbSystem
	for _, c := range ix.keys[k] {
		if connTenant == "" || c.Tenant == connTenant {
			cands = append(cands, c)
		}
	}
	if len(cands) > 1 && site != "" {
		var local []gbSystem
		for _, c := range cands {
			if c.Site == site {
				local = append(local, c)
			}
		}
		if len(local) > 0 {
			cands = local
		}
	}
	return cands
}

// nameKeys are the index keys of a scanned host name: the full name, then (for a name with a domain) the bare agent
// host name.
func nameKeys(hostname string) []string {
	if hostname == "" || net.ParseIP(hostname) != nil {
		return nil
	}
	keys := []string{hostname}
	if short, _, ok := strings.Cut(hostname, "."); ok {
		keys = append(keys, "short:"+short)
	}
	return keys
}

func found(c gbSystem) store.GreenboneMatch {
	return store.GreenboneMatch{Tenant: c.Tenant, SystemKind: c.Kind, SystemID: c.ID, System: c.Name, Site: c.Site}
}

// match finds the system a scanned host belongs to: by address, then by host name (full, then the bare name of an
// agent host). Only systems of the connection's tenant count; with several candidates those at the collector's site
// are preferred. Still several: no system, visible to their tenant when they share one. A connection for all tenants
// trusts a private (shared-range) address only when the scanned host name names the same system, or when no other
// tenant can own it (an installation with one tenant, or all systems with the address are of one tenant and at the
// reading collector's site): otherwise the address may belong to an unmonitored host of another tenant's network.
func (ix gbIndex) match(connTenant, site, ip, hostname string) store.GreenboneMatch {
	hostname = strings.ToLower(strings.TrimSuffix(hostname, "."))
	ip = strings.ToLower(ip)
	byName := func() []gbSystem {
		for _, k := range nameKeys(hostname) {
			if c := ix.candidates(k, connTenant, site); len(c) > 0 {
				return c
			}
		}
		return nil
	}
	if connTenant == "" && sharedRange(ip) {
		byIP := ix.candidates(ip, "", site)
		if len(byIP) == 0 {
			return ix.decide(connTenant, byName())
		}
		var both []gbSystem
		for _, c := range byName() {
			if slices.Contains(byIP, c) {
				both = append(both, c)
			}
		}
		if len(both) == 1 {
			return found(both[0])
		}
		if oneTenant(byIP) && (ix.tenants <= 1 || (site != "" && allAtSite(byIP, site))) {
			return ix.decide(byIP[0].Tenant, byIP)
		}
		// the address alone does not tell which tenant's host it is
		return store.GreenboneMatch{Ambiguous: len(byIP) > 1 || len(both) > 1}
	}
	if c := ix.candidates(ip, connTenant, site); len(c) > 0 {
		return ix.decide(connTenant, c)
	}
	return ix.decide(connTenant, byName())
}

func oneTenant(c []gbSystem) bool {
	for _, x := range c[1:] {
		if x.Tenant != c[0].Tenant {
			return false
		}
	}
	return true
}

func allAtSite(c []gbSystem, site string) bool {
	for _, x := range c {
		if x.Site != site {
			return false
		}
	}
	return true
}

// decide turns the candidates of one key into a match.
func (ix gbIndex) decide(connTenant string, cands []gbSystem) store.GreenboneMatch {
	switch {
	case len(cands) == 1:
		return found(cands[0])
	case len(cands) > 1:
		m := store.GreenboneMatch{Tenant: connTenant, Ambiguous: true}
		same := true
		for _, c := range cands[1:] {
			same = same && c.Tenant == cands[0].Tenant
		}
		if same {
			m.Tenant = cands[0].Tenant
		}
		return m
	}
	return store.GreenboneMatch{Tenant: connTenant}
}

// greenboneSite is the site of a connection's collector ("" for the core).
func (s *Server) greenboneSite(ctx context.Context, tenant, collector string) string {
	if collector == "" {
		return ""
	}
	if a, err := s.opt.Store.AgentByName(ctx, tenant, collector); err == nil {
		return a.Site
	}
	return ""
}

var oidPattern = regexp.MustCompile(`^[0-9]+(\.[0-9]+){2,40}$`)

// importGreenbone checks a fetch's results, matches them to the systems and stores them.
func (s *Server) importGreenbone(ctx context.Context, g store.GreenboneConnection, rep greenbone.Report) error {
	out := store.GreenboneOutcome{GMPVersion: clip(rep.Version, 40), Truncated: rep.Truncated}
	if rep.Error != "" {
		out.Error = clip(rep.Error, 500)
		s.log.Warn("greenbone import failed", "connection", g.Name, "err", out.Error)
		return s.opt.Store.RecordGreenbone(ctx, g.ID, out)
	}
	ix, err := s.greenboneIndex(ctx)
	if err != nil {
		return err
	}
	site := s.greenboneSite(ctx, g.Tenant, g.Collector)
	// most severe first: above the cap, the least severe results go
	// (NaN or out-of-range scores first go: they would break the order and could push valid results past the cap)
	rep.Results = slices.DeleteFunc(rep.Results, func(r greenbone.Result) bool {
		return math.IsNaN(r.Severity) || r.Severity <= 0 || r.Severity > 10
	})
	sort.SliceStable(rep.Results, func(i, j int) bool { return rep.Results[i].Severity > rep.Results[j].Severity })
	type key struct{ ip, port, oid string }
	byKey := map[key]int{}
	matches := map[[2]string]store.GreenboneMatch{}
	cves := false
	for _, res := range rep.Results {
		addr, err := netip.ParseAddr(strings.TrimSpace(res.Host))
		if err != nil || res.Severity <= 0 || res.Severity > 10 || math.IsNaN(res.Severity) || res.QoD < g.MinQoD || res.QoD > 100 {
			continue // not an address, a log message, or below the connection's QoD threshold
		}
		oid := strings.TrimSpace(res.OID)
		if !oidPattern.MatchString(oid) {
			continue
		}
		in := store.GreenboneFindingInput{
			IP: addr.Unmap().String(), Port: clip(res.Port, 64), OID: oid, Hostname: strings.ToLower(clip(res.Hostname, 253)),
			Name: clip(res.Name, 300), Severity: greenbone.Level(res.Severity), Score: math.Round(res.Severity*10) / 10, QoD: res.QoD,
			Solution: clip(res.Solution, 2000), SolutionType: clip(res.SolutionType, 40), Task: clip(res.Task, 200),
		}
		if in.Port == "" {
			in.Port = "general"
		}
		for _, c := range res.CVEs {
			c = strings.ToUpper(strings.TrimSpace(c))
			if strings.HasPrefix(c, "CVE-") && len(c) <= 20 && !slices.Contains(in.CVEs, c) && len(in.CVEs) < 200 {
				in.CVEs = append(in.CVEs, c)
			}
		}
		cves = cves || len(in.CVEs) > 0
		mk := [2]string{in.IP, in.Hostname}
		m, ok := matches[mk]
		if !ok {
			m = ix.match(g.Tenant, site, in.IP, in.Hostname)
			matches[mk] = m
		}
		in.GreenboneMatch = m
		k := key{in.IP, in.Port, in.OID}
		if i, dup := byKey[k]; dup {
			// the same test on the same port in two tasks' reports: keep the more severe
			if in.Score > out.Findings[i].Score {
				out.Findings[i] = in
			}
			continue
		}
		if len(out.Findings) >= greenbone.MaxResults {
			out.Truncated = true
			break
		}
		byKey[k] = len(out.Findings)
		out.Findings = append(out.Findings, in)
	}
	reports := rep.Reports
	if len(reports) > greenbone.MaxTasks {
		reports = reports[:greenbone.MaxTasks]
	}
	for i := range reports {
		reports[i].Task, reports[i].TaskID = clip(reports[i].Task, 200), clip(reports[i].TaskID, 64)
		reports[i].ReportID, reports[i].Time = clip(reports[i].ReportID, 64), clip(reports[i].Time, 40)
	}
	out.Reports, _ = json.Marshal(reports)
	if err := s.opt.Store.RecordGreenbone(ctx, g.ID, out); err != nil {
		return err
	}
	s.log.Info("greenbone import", "connection", g.Name, "reports", len(reports), "findings", len(out.Findings), "truncated", out.Truncated)
	if cves {
		s.kickThreatIntel()
	}
	return nil
}

// RunGreenbone fetches the due reports of the connections read by the core and matches the findings to the
// systems again every few minutes (systems added or removed since the import).
func (s *Server) RunGreenbone(ctx context.Context) {
	tick := time.NewTicker(greenboneTick)
	defer tick.Stop()
	lastRematch := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		s.fetchGreenbone(ctx)
		if time.Since(lastRematch) >= greenboneRematch {
			lastRematch = time.Now()
			if err := s.rematchGreenbone(ctx); err != nil && ctx.Err() == nil {
				s.log.Warn("greenbone rematch failed", "err", err)
			}
		}
	}
}

func (s *Server) fetchGreenbone(ctx context.Context) {
	conns, err := s.opt.Store.ClaimGreenboneRuns(ctx, "", "")
	if err != nil {
		if ctx.Err() == nil {
			s.log.Warn("greenbone: due connections not loaded", "err", err)
		}
		return
	}
	var dial greenbone.Dialer
	if s.opt.NetGuard != nil {
		dial = s.opt.NetGuard.DialContext
	}
	for _, g := range conns {
		job, err := s.greenboneJob(g)
		var rep greenbone.Report
		if err != nil {
			rep = greenbone.Report{Connection: g.ID, Error: "credentials: " + err.Error()}
		} else {
			rep = greenbone.Fetch(ctx, job, dial)
		}
		if ctx.Err() != nil {
			return
		}
		if err := s.importGreenbone(ctx, g, rep); err != nil {
			s.log.Warn("greenbone import not stored", "connection", g.Name, "err", err)
		}
	}
}

func (s *Server) greenboneJob(g store.GreenboneConnection) (greenbone.Job, error) {
	c, err := s.greenboneCredentials(g)
	if err != nil {
		return greenbone.Job{}, err
	}
	if c.Password == "" {
		return greenbone.Job{}, errors.New("not stored")
	}
	return greenbone.Job{Connection: g.ID, Address: g.Address, Username: c.Username, Password: c.Password, VerifyTLS: g.VerifyTLS,
		CA: g.CA, MinQoD: g.MinQoD, TaskFilter: g.TaskFilter}, nil
}

// rematchGreenbone matches the scanned hosts to the systems again.
func (s *Server) rematchGreenbone(ctx context.Context) error {
	keys, err := s.opt.Store.GreenboneHostKeys(ctx)
	if err != nil || len(keys) == 0 {
		return err
	}
	ix, err := s.greenboneIndex(ctx)
	if err != nil {
		return err
	}
	sites := map[[2]string]string{}
	for _, k := range keys {
		sk := [2]string{k.ConnTenant, k.Collector}
		site, ok := sites[sk]
		if !ok {
			site = s.greenboneSite(ctx, k.ConnTenant, k.Collector)
			sites[sk] = site
		}
		m := ix.match(k.ConnTenant, site, k.IP, k.Hostname)
		if m == k.GreenboneMatch {
			continue
		}
		k.GreenboneMatch = m
		if err := s.opt.Store.SetGreenboneMatch(ctx, k); err != nil {
			return err
		}
	}
	return nil
}

// ---------- collector side ----------

func (s *Server) collectorGreenboneClaim(w http.ResponseWriter, r *http.Request) {
	tenant, collector, ok := s.collectorCaller(w, r)
	if !ok {
		return
	}
	conns, err := s.opt.Store.ClaimGreenboneRuns(r.Context(), tenant, collector)
	if err != nil {
		s.internalError(w, err)
		return
	}
	jobs := []greenbone.Job{}
	for _, g := range conns {
		job, err := s.greenboneJob(g)
		if err != nil {
			s.log.Warn("greenbone credentials not decrypted", "connection", g.ID, "err", err)
			if err := s.importGreenbone(r.Context(), g, greenbone.Report{Error: "credentials: " + err.Error()}); err != nil {
				s.log.Warn("greenbone import not stored", "connection", g.Name, "err", err)
			}
			continue
		}
		jobs = append(jobs, job)
	}
	if len(jobs) > 0 {
		s.log.Info("greenbone fetch handed to collector", "tenant", tenant, "collector", collector, "connections", len(jobs))
	}
	writeJSON(w, http.StatusOK, map[string]any{"jobs": jobs})
}

func (s *Server) collectorGreenboneReport(w http.ResponseWriter, r *http.Request) {
	tenant, collector, ok := s.collectorCaller(w, r)
	if !ok {
		return
	}
	b, err := s.body(w, r, maxGreenboneReport)
	if err != nil {
		apiError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	var rep greenbone.Report
	if err := json.Unmarshal(b, &rep); err != nil {
		apiError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	g, err := s.opt.Store.GreenboneConnectionByID(r.Context(), rep.Connection)
	// only the collector of the connection, and only for a fetch it claimed and has not reported yet
	claimed := g.RunStartedAt != nil && (g.LastRunAt == nil || g.LastRunAt.Before(*g.RunStartedAt))
	if errors.Is(err, store.ErrNotFound) || (err == nil && (g.Tenant != tenant || g.Collector != collector || !claimed)) {
		apiError(w, http.StatusForbidden, "not_assigned", "")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	if err := s.importGreenbone(r.Context(), g, rep); err != nil {
		s.internalError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---------- security view ----------

// networkFindingRow is a finding with the threat intelligence of its CVEs: exploited when one of them is in KEV, the
// highest EPSS of them.
type networkFindingRow struct {
	store.GreenboneFinding
	ConnectionName string           `json:"connectionName"`
	Intel          threatintel.Info `json:"intel"`
	// ExploitedCVEs: the CVEs in the KEV catalogue
	ExploitedCVEs []string `json:"exploitedCves,omitempty"`
}

// networkIntel combines the threat intelligence of the CVEs of one finding.
func (s *Server) networkIntel(cves []string) (threatintel.Info, []string) {
	var out threatintel.Info
	var kev []string
	for _, c := range cves {
		i := s.opt.ThreatIntel.Lookup(c)
		if i.KEV {
			kev = append(kev, c)
			if !out.KEV {
				out.KEV, out.KEVAdded, out.KEVDue, out.KEVName = true, i.KEVAdded, i.KEVDue, i.KEVName
			}
			out.Ransomware = out.Ransomware || i.Ransomware
		}
		if i.EPSS > out.EPSS {
			out.EPSS, out.Percentile = i.EPSS, i.Percentile
		}
		out.EPSSScored = out.EPSSScored || i.EPSSScored
	}
	return out, kev
}

// networkStatus is what viewers learn about the connections: no addresses, users or errors in detail.
type networkStatus struct {
	ID            int64      `json:"id"`
	Name          string     `json:"name"`
	Tenant        string     `json:"tenant"`
	LastSuccessAt *time.Time `json:"lastSuccessAt"`
	Failing       bool       `json:"failing"`
	Results       int        `json:"results"`
	Truncated     bool       `json:"truncated"`
}

// GET /api/v1/security/network?severity=&q=&exploited=1&match=all|matched|unmatched&tenant=&kind=&system=&sort=&limit=
// – results of the Greenbone scans, ordered like the other vulnerability lists: exploited first, then severity.
func (s *Server) networkVulnerabilities(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	sc := requestScope(r)
	q := r.URL.Query()
	fq := store.GreenboneFindingQuery{Text: strings.TrimSpace(q.Get("q")), Limit: 200}
	if !sc.all {
		fq.Tenants = sc.list()
	}
	if n, err := strconv.Atoi(q.Get("limit")); err == nil && n > 0 && n <= 500 {
		fq.Limit = n
	}
	if kind := q.Get("kind"); kind != "" {
		id, err := strconv.ParseInt(q.Get("system"), 10, 64)
		if err != nil || (kind != "host" && kind != "device" && kind != "extension") {
			apiError(w, http.StatusBadRequest, "bad_request", "kind (host, device, extension) and system (ID) expected")
			return
		}
		fq.Tenant, fq.SystemKind, fq.SystemID = q.Get("tenant"), kind, id
	}
	switch q.Get("match") {
	case "matched":
		fq.Matched = true
	case "unmatched":
		fq.Unmatched = true
	}
	for _, sev := range strings.Split(q.Get("severity"), ",") {
		if sev = strings.ToLower(strings.TrimSpace(sev)); sev != "" {
			fq.Severities = append(fq.Severities, sev)
		}
	}
	byPriority := q.Get("sort") != "severity"
	fq.BySeverity = !byPriority
	exploitedOnly := q.Get("exploited") == "1"
	if (byPriority || exploitedOnly) && s.opt.ThreatIntel.Status().KEVCount > 0 {
		all, err := s.opt.Store.GreenboneCVEs(ctx)
		if err != nil {
			s.internalError(w, err)
			return
		}
		kev := s.opt.ThreatIntel.Exploited(all)
		if byPriority {
			fq.KEV = kev
		}
		if exploitedOnly {
			fq.CVEs = kev
		}
	}
	if exploitedOnly {
		if fq.CVEs == nil {
			fq.CVEs = []string{}
		}
		fq.Severities = nil
	}
	list, total, err := s.opt.Store.GreenboneFindings(ctx, fq)
	if err != nil {
		s.internalError(w, err)
		return
	}
	conns, err := s.opt.Store.ListGreenboneConnections(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	names := map[int64]string{}
	status := []networkStatus{}
	for _, g := range conns {
		names[g.ID] = g.Name
		// connections for all tenants also feed tenant users' systems: they see their name and state
		if !g.Enabled || (g.Tenant != "" && !sc.allows(g.Tenant)) {
			continue
		}
		st := networkStatus{ID: g.ID, Name: g.Name, Tenant: g.Tenant, LastSuccessAt: g.LastSuccessAt, Failing: g.LastError != ""}
		if greenboneVisible(sc, g) {
			st.Results, st.Truncated = g.LastResults, g.Truncated
		}
		status = append(status, st)
	}
	out := make([]networkFindingRow, 0, len(list))
	for _, f := range list {
		row := networkFindingRow{GreenboneFinding: f, ConnectionName: names[f.Connection]}
		row.Intel, row.ExploitedCVEs = s.networkIntel(f.CVEs)
		out = append(out, row)
	}
	if byPriority {
		sort.SliceStable(out, func(i, j int) bool { return networkPriorityLess(out[i], out[j]) })
	}
	matched, unmatched, err := s.opt.Store.GreenboneCounts(ctx, fq.Tenants)
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"vulnerabilities": out, "total": total, "intel": s.opt.ThreatIntel.Status(), "connections": status,
		"counts": map[string]any{"matched": matched, "unmatched": unmatched},
	})
}

// networkPriorityLess orders like priorityLess: exploited, matched systems, EPSS, severity, score.
func networkPriorityLess(a, b networkFindingRow) bool {
	if a.Intel.KEV != b.Intel.KEV {
		return a.Intel.KEV
	}
	if (a.SystemKind != "") != (b.SystemKind != "") {
		return a.SystemKind != ""
	}
	if a.Intel.EPSS != b.Intel.EPSS {
		return a.Intel.EPSS > b.Intel.EPSS
	}
	if sevRank[a.Severity] != sevRank[b.Severity] {
		return sevRank[a.Severity] < sevRank[b.Severity]
	}
	return a.Score > b.Score
}

// NetworkVulns feeds the alert rule "network vulnerability" (alerting.NetworkSource): findings on monitored systems
// that are high or critical or have a CVE in the KEV catalogue.
func (s *Server) NetworkVulns(ctx context.Context) ([]alerting.NetworkHit, error) {
	all, err := s.opt.Store.GreenboneCVEs(ctx)
	if err != nil {
		return nil, err
	}
	var kevList []string
	if len(all) > 0 && s.opt.ThreatIntel.Status().Enabled {
		kevList = s.opt.ThreatIntel.Exploited(all)
	}
	findings, _, err := s.opt.Store.GreenboneFindings(ctx, store.GreenboneFindingQuery{Matched: true, Alerting: true, KEV: kevList, Limit: 100000})
	if err != nil {
		return nil, err
	}
	kev := map[string]bool{}
	for _, c := range kevList {
		kev[c] = true
	}
	return alerting.GroupNetworkFindings(findings, kev), nil
}
