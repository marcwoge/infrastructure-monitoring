// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"ironwatch/internal/agentcfg"
	"ironwatch/internal/alerting"
	"ironwatch/internal/discovery"
	"ironwatch/internal/discovery/oui"
	"ironwatch/internal/store"
)

// Network discovery: administrators configure per site collector which ranges its runner sweeps; the runner
// claims due runs (POST /agent/discovery/claim) and reports the hosts found (POST /agent/discovery/report). The
// list of devices is scoped to the user's tenants like all monitoring data.

const maxDiscoveryReport = 8 << 20

type discoverySiteView struct {
	store.DiscoverySite
	// SNMPCount: number of stored SNMP credentials (the values are never returned)
	SNMPCount int `json:"snmpCount"`
}

type discoveryCollector struct {
	Tenant    string `json:"tenant"`
	Collector string `json:"collector"`
	Site      string `json:"site"`
	Version   string `json:"version"`
}

func (s *Server) discoveryCredentials(site store.DiscoverySite) ([]discovery.SNMPCredential, error) {
	raw, err := s.openSecret(store.TableDiscovery, site.ID, site.Secret)
	if err != nil || raw == nil {
		return nil, err
	}
	var creds []discovery.SNMPCredential
	return creds, json.Unmarshal(raw, &creds)
}

func (s *Server) listDiscoverySites(w http.ResponseWriter, r *http.Request) {
	sites, err := s.opt.Store.ListDiscoverySites(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	sc := requestScope(r)
	out := []discoverySiteView{}
	for _, site := range sites {
		if !sc.allows(site.Tenant) {
			continue
		}
		v := discoverySiteView{DiscoverySite: site}
		if creds, err := s.discoveryCredentials(site); err == nil {
			v.SNMPCount = len(creds)
		} else {
			s.log.Warn("discovery credentials not decrypted", "site", site.ID, "err", err)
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
		"sites": out, "collectors": collectors,
		"defaults": map[string]any{"ports": discovery.DefaultPorts, "rate": discovery.DefaultRate, "intervalHours": discovery.DefaultIntervalHours},
	})
}

type discoverySiteInput struct {
	Tenant        string   `json:"tenant"`
	Collector     string   `json:"collector"`
	Enabled       bool     `json:"enabled"`
	Subnets       []string `json:"subnets"`
	Exclude       []string `json:"exclude"`
	Ports         []int    `json:"ports"`
	Rate          int      `json:"rate"`
	IntervalHours int      `json:"intervalHours"`
	AlertUnknown  bool     `json:"alertUnknown"`
	// SNMP replaces the stored credentials (nil = keep them, [] = remove them)
	SNMP *[]discovery.SNMPCredential `json:"snmp"`
}

func (s *Server) saveDiscoverySite(w http.ResponseWriter, r *http.Request) {
	var id int64
	if r.Method == http.MethodPut {
		var ok bool
		if id, ok = pathID(w, r); !ok {
			return
		}
	}
	var req discoverySiteInput
	if !decodeJSON(w, r, &req) {
		return
	}
	var existing store.DiscoverySite
	var tenantID int64
	if id != 0 {
		var err error
		existing, err = s.opt.Store.DiscoverySiteByID(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) || (err == nil && !requestScope(r).allows(existing.Tenant)) {
			apiError(w, http.StatusNotFound, "not_found", "")
			return
		}
		if err != nil {
			s.internalError(w, err)
			return
		}
		// a site stays with its collector
		req.Tenant, req.Collector = existing.Tenant, existing.Collector
		tenantID = existing.TenantID
	} else {
		if req.Tenant == agentcfg.CentralTenant {
			fieldError(w, "collector", "the central collector has no runner and cannot sweep networks; install a site collector in the network")
			return
		}
		agent, err := s.opt.Store.AgentByName(r.Context(), req.Tenant, req.Collector)
		if errors.Is(err, store.ErrNotFound) || (err == nil && agent.Kind != agentcfg.KindCollector) || !requestScope(r).allows(req.Tenant) {
			fieldError(w, "collector", "no such site collector for this tenant")
			return
		}
		if err != nil {
			s.internalError(w, err)
			return
		}
		tenants, err := s.opt.Store.ListTenants(r.Context())
		if err != nil {
			s.internalError(w, err)
			return
		}
		for _, t := range tenants {
			if t.Slug == req.Tenant {
				tenantID = t.ID
			}
		}
		if tenantID == 0 {
			fieldError(w, "tenant", "no such tenant")
			return
		}
	}
	cfg := discovery.Config{Subnets: req.Subnets, Exclude: req.Exclude, Ports: req.Ports, Rate: req.Rate}
	if field, err := cfg.Normalize(); err != nil {
		fieldError(w, field, err.Error())
		return
	}
	if req.IntervalHours == 0 {
		req.IntervalHours = discovery.DefaultIntervalHours
	}
	if req.IntervalHours < 1 || req.IntervalHours > discovery.MaxIntervalHours {
		fieldError(w, "intervalHours", "between 1 and "+strconv.Itoa(discovery.MaxIntervalHours)+" hours")
		return
	}
	var secret json.RawMessage
	clearSNMP := false
	if req.SNMP != nil {
		if len(*req.SNMP) > discovery.MaxCredential {
			fieldError(w, "snmp", "at most "+strconv.Itoa(discovery.MaxCredential)+" credentials")
			return
		}
		for i, c := range *req.SNMP {
			if err := discovery.CheckCredential(c); err != nil {
				fieldError(w, "snmp."+strconv.Itoa(i), err.Error())
				return
			}
		}
		if len(*req.SNMP) == 0 {
			clearSNMP = true
		} else {
			secret, _ = json.Marshal(*req.SNMP)
		}
	} else if id != 0 && existing.HasSecret {
		// stored credentials would be sent to hosts they did not reach before (a new range, or addresses no longer
		// excluded): enter them again
		for _, n := range cfg.Subnets {
			if !slices.Contains(existing.Subnets, n) {
				secretRequired(w, "snmp")
				return
			}
		}
		for _, x := range existing.Exclude {
			if !slices.Contains(cfg.Exclude, x) {
				secretRequired(w, "snmp")
				return
			}
		}
	}
	site := store.DiscoverySite{
		ID: id, TenantID: tenantID, Tenant: req.Tenant, Collector: req.Collector, Enabled: req.Enabled, Subnets: cfg.Subnets, Exclude: cfg.Exclude,
		Ports: cfg.Ports, Rate: cfg.Rate, IntervalHours: req.IntervalHours, AlertUnknown: req.AlertUnknown,
		SealSecret: s.sealFor(store.TableDiscovery, secret),
	}
	newID, err := s.opt.Store.SaveDiscoverySite(r.Context(), site)
	if errors.Is(err, store.ErrConflict) {
		fieldError(w, "collector", "this collector already has a discovery configuration")
		return
	}
	if err == nil && clearSNMP && id != 0 {
		err = s.opt.Store.ClearDiscoveryCredentials(r.Context(), id)
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "discovery.site.save", req.Tenant+"/"+req.Collector, map[string]any{
		"subnets": cfg.Subnets, "exclude": cfg.Exclude, "ports": cfg.Ports, "rate": cfg.Rate, "intervalHours": req.IntervalHours,
		"enabled": req.Enabled, "alertUnknown": req.AlertUnknown, "snmpChanged": req.SNMP != nil,
	})
	writeJSON(w, http.StatusOK, map[string]int64{"id": newID})
}

// discoverySite loads the site of the path for the request's user (404 outside the user's tenants).
func (s *Server) discoverySite(w http.ResponseWriter, r *http.Request) (store.DiscoverySite, bool) {
	id, ok := pathID(w, r)
	if !ok {
		return store.DiscoverySite{}, false
	}
	site, err := s.opt.Store.DiscoverySiteByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !requestScope(r).allows(site.Tenant)) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return site, false
	}
	if err != nil {
		s.internalError(w, err)
		return site, false
	}
	return site, true
}

func (s *Server) deleteDiscoverySite(w http.ResponseWriter, r *http.Request) {
	site, ok := s.discoverySite(w, r)
	if !ok {
		return
	}
	if err := s.opt.Store.DeleteDiscoverySite(r.Context(), site.ID); err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "discovery.site.delete", site.Tenant+"/"+site.Collector, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) runDiscoverySite(w http.ResponseWriter, r *http.Request) {
	site, ok := s.discoverySite(w, r)
	if !ok {
		return
	}
	if err := s.opt.Store.RequestDiscoveryRun(r.Context(), site.ID); err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "discovery.site.run", site.Tenant+"/"+site.Collector, nil)
	w.WriteHeader(http.StatusNoContent)
}

// acknowledgeDiscoverySite marks all new devices of a site as known (after reviewing a first run).
func (s *Server) acknowledgeDiscoverySite(w http.ResponseWriter, r *http.Request) {
	site, ok := s.discoverySite(w, r)
	if !ok {
		return
	}
	n, err := s.opt.Store.MarkDiscoveredKnown(r.Context(), site.ID, currentUser(r).Username)
	if err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "discovery.site.acknowledge", site.Tenant+"/"+site.Collector, map[string]any{"devices": n})
	writeJSON(w, http.StatusOK, map[string]int64{"devices": n})
}

// discoveredView is a device with what the core derives: type, matching packages and whether it is monitored.
type discoveredView struct {
	store.DiscoveredDevice
	Type      string                   `json:"type"`
	Packages  []discovery.PackageMatch `json:"packages"`
	Monitored bool                     `json:"monitored"`
}

func identityOf(d store.DiscoveredDevice) discovery.Identity {
	id := discovery.Identity{Vendor: d.Vendor, Hostname: d.Hostname, Ports: d.Ports}
	if d.SNMPDescr != "" || d.SNMPOID != "" || d.SNMPName != "" {
		id.SNMP = &discovery.SNMPIdentity{Name: d.SNMPName, Descr: d.SNMPDescr, ObjectID: d.SNMPOID}
	}
	return id
}

func (s *Server) listDiscovered(w http.ResponseWriter, r *http.Request) {
	q := store.DiscoveredQuery{}
	if v := r.URL.Query().Get("site"); v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			apiError(w, http.StatusBadRequest, "bad_request", "site must be a number")
			return
		}
		q.Site = id
	}
	sc := requestScope(r)
	if !sc.all {
		q.Tenants = sc.list()
		if q.Tenants == nil {
			q.Tenants = []string{}
		}
	}
	list, err := s.opt.Store.ListDiscovered(r.Context(), q)
	if err != nil {
		s.internalError(w, err)
		return
	}
	monitored, err := s.monitoredIndex(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	out := make([]discoveredView, 0, len(list))
	for _, d := range list {
		if !sc.allows(d.Tenant) { // also enforced by the query
			continue
		}
		g := discovery.Classify(identityOf(d))
		out = append(out, discoveredView{DiscoveredDevice: d, Type: g.Type, Packages: g.Packages, Monitored: monitored.has(d)})
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": out})
}

func (s *Server) setDiscoveredStatus(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req struct {
		Status string `json:"status"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Status != "new" && req.Status != "ignored" && req.Status != "known" {
		fieldError(w, "status", "new, ignored or known")
		return
	}
	d, err := s.opt.Store.DiscoveredByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !requestScope(r).allows(d.Tenant)) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	if err := s.opt.Store.SetDiscoveredStatus(r.Context(), id, req.Status, currentUser(r).Username); err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "discovery.device.status", d.Tenant+"/"+d.Collector+"/"+d.IP, map[string]any{"status": req.Status, "mac": d.MAC})
	w.WriteHeader(http.StatusNoContent)
}

// monitored is the set of addresses and names monitored per tenant: devices, extension instances, checks and
// systems with an agent.
type monitored map[string]map[string]bool

func (m monitored) add(tenant, value string) {
	h := hostOf(value)
	if h == "" {
		return
	}
	if m[tenant] == nil {
		m[tenant] = map[string]bool{}
	}
	m[tenant][h] = true
}

// hostOf extracts the host of an address, "host:port" or URL, lower case.
func hostOf(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if strings.Contains(v, "://") {
		if u, err := url.Parse(v); err == nil {
			return strings.ToLower(u.Hostname())
		}
		return ""
	}
	if h, _, err := net.SplitHostPort(v); err == nil {
		v = h
	}
	return strings.ToLower(strings.Trim(v, "[]"))
}

func (m monitored) has(d store.DiscoveredDevice) bool {
	set := m[d.Tenant]
	if set == nil {
		return false
	}
	for _, n := range []string{d.IP, d.Hostname, d.SNMPName} {
		n = strings.ToLower(strings.TrimSpace(n))
		if n == "" {
			continue
		}
		short, _, _ := strings.Cut(n, ".")
		if set[n] || (net.ParseIP(n) == nil && set[short]) {
			return true
		}
	}
	return false
}

// addressSettings are the settings of extension instances that name the device.
var addressSettings = []string{"address", "url", "host", "target", "management_url"}

func (s *Server) monitoredIndex(ctx context.Context) (monitored, error) {
	m := monitored{}
	devices, err := s.opt.Store.ListDevices(ctx)
	if err != nil {
		return nil, err
	}
	for _, d := range devices {
		m.add(d.TenantSlug, d.Address)
	}
	insts, err := s.opt.Store.ListExtensionInstances(ctx)
	if err != nil {
		return nil, err
	}
	for _, i := range insts {
		for _, k := range addressSettings {
			m.add(i.TenantSlug, i.Settings[k])
		}
	}
	checks, err := s.opt.Store.ListChecks(ctx)
	if err != nil {
		return nil, err
	}
	for _, c := range checks {
		m.add(c.TenantSlug, c.Target)
	}
	hosts, err := s.opt.Store.ListHosts(ctx)
	if err != nil {
		return nil, err
	}
	for _, h := range hosts {
		m.add(h.Tenant, h.Host)
	}
	return m, nil
}

// UnknownDevices feeds the alert rule "unknown device in network" (alerting.UnknownDeviceSource).
func (s *Server) UnknownDevices(ctx context.Context) ([]alerting.UnknownDevice, error) {
	list, err := s.opt.Store.ListDiscovered(ctx, store.DiscoveredQuery{AlertingOnly: true})
	if err != nil || len(list) == 0 {
		return nil, err
	}
	mon, err := s.monitoredIndex(ctx)
	if err != nil {
		return nil, err
	}
	var out []alerting.UnknownDevice
	for _, d := range list {
		if mon.has(d) {
			continue
		}
		out = append(out, alerting.UnknownDevice{
			Tenant: d.Tenant, Collector: d.Collector, Ident: d.Ident, IP: d.IP, MAC: d.MAC, Vendor: d.Vendor, Hostname: d.Hostname,
			Type: discovery.Classify(identityOf(d)).Type,
		})
	}
	return out, nil
}

// ---------- collector side ----------

func (s *Server) collectorDiscoveryClaim(w http.ResponseWriter, r *http.Request) {
	tenant, collector, ok := s.collectorCaller(w, r)
	if !ok {
		return
	}
	site, due, err := s.opt.Store.ClaimDiscoveryRun(r.Context(), tenant, collector)
	if err != nil {
		s.internalError(w, err)
		return
	}
	if !due {
		writeJSON(w, http.StatusOK, map[string]any{"job": nil})
		return
	}
	creds, err := s.discoveryCredentials(site)
	if err != nil {
		s.log.Warn("discovery credentials not decrypted; running without SNMP", "site", site.ID, "err", err)
		creds = nil
	}
	if creds == nil {
		creds = []discovery.SNMPCredential{}
	}
	s.log.Info("discovery run handed to collector", "tenant", tenant, "collector", collector, "subnets", site.Subnets)
	writeJSON(w, http.StatusOK, map[string]any{"job": discovery.Job{
		Site: site.ID, Subnets: site.Subnets, Exclude: site.Exclude, Ports: site.Ports, Rate: site.Rate, SNMP: creds,
	}})
}

// clip shortens a reported text to n bytes of valid UTF-8 without control characters.
func clip(v string, n int) string {
	v = strings.Map(func(r rune) rune {
		if r < 0x20 && r != '\n' && r != '\t' || r == 0x7f {
			return -1
		}
		return r
	}, strings.ToValidUTF8(v, ""))
	v = strings.TrimSpace(v)
	for len(v) > n {
		_, size := utf8.DecodeLastRuneInString(v)
		v = v[:len(v)-size]
	}
	return v
}

func (s *Server) collectorDiscoveryReport(w http.ResponseWriter, r *http.Request) {
	tenant, collector, ok := s.collectorCaller(w, r)
	if !ok {
		return
	}
	var rep discovery.Report
	if err := json.NewDecoder(io.LimitReader(r.Body, maxDiscoveryReport)).Decode(&rep); err != nil {
		apiError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	site, err := s.opt.Store.DiscoverySiteByID(r.Context(), rep.Site)
	if errors.Is(err, store.ErrNotFound) || (err == nil && (site.Tenant != tenant || site.Collector != collector || site.RunStartedAt == nil)) {
		apiError(w, http.StatusForbidden, "not_assigned", "")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	// only what the site may scan: addresses in its ranges, ports of its list
	scope := discovery.NewScope(site.Subnets, site.Exclude)
	seen := map[string]bool{}
	var devices []store.DiscoveredInput
	for _, f := range rep.Devices {
		ip, err := netip.ParseAddr(f.IP)
		if err != nil || !scope.Contains(ip) {
			continue
		}
		in := store.DiscoveredInput{IP: ip.Unmap().String(), MAC: discovery.NormalizeMAC(f.MAC), Hostname: clip(f.Hostname, 253)}
		in.RandomMAC = discovery.RandomizedMAC(in.MAC)
		ident := in.Ident()
		if seen[ident] || len(devices) >= discovery.MaxDevices {
			continue
		}
		seen[ident] = true
		in.Vendor = oui.Vendor(in.MAC)
		for _, p := range f.Ports {
			if slices.Contains(site.Ports, p) && !slices.Contains(in.Ports, p) {
				in.Ports = append(in.Ports, p)
			}
		}
		slices.Sort(in.Ports)
		if f.SNMP != nil {
			in.SNMPName, in.SNMPDescr, in.SNMPObjectID = clip(f.SNMP.Name, 255), clip(f.SNMP.Descr, 1024), clip(f.SNMP.ObjectID, 128)
		}
		devices = append(devices, in)
	}
	if err := s.opt.Store.RecordDiscovery(r.Context(), site.ID, max(rep.Scanned, 0), clip(rep.Error, 500), rep.Error == "", devices); err != nil {
		s.internalError(w, err)
		return
	}
	s.log.Info("discovery report", "tenant", tenant, "collector", collector, "devices", len(devices), "scanned", rep.Scanned)
	w.WriteHeader(http.StatusNoContent)
}
