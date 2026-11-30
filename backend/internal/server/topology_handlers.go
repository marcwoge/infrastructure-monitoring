// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"ironwatch/internal/alerting"
	"ironwatch/internal/store"
	"ironwatch/internal/topology"
	"ironwatch/internal/upstream"
)

// Topology map: built on every request from the host registry, the dependencies of the alert engine, the
// neighbours (LLDP, CDP) of SNMP devices, network discovery results and links drawn by hand, then limited to the
// tenants the user may see (topology.Project).

const (
	maxTopologyReport   = 4 << 20
	maxTopologyTargets  = 20 // devices per claim
	maxTopologyPins     = 500
	maxTopologyLabelLen = 100
	topologyCoordLimit  = 1e6
)

// topologyInput collects what the map is built from (all tenants).
func (s *Server) topologyInput(ctx context.Context) (topology.Input, error) {
	in := topology.Input{Now: time.Now()}
	var err error
	if in.Hosts, err = s.opt.Store.ListHosts(ctx); err != nil {
		return in, err
	}
	query := func(context.Context, string) ([]upstream.Sample, error) { return nil, nil }
	if s.opt.Data != nil {
		query = func(ctx context.Context, q string) ([]upstream.Sample, error) {
			return s.opt.Data.QueryFiltered(ctx, q, "")
		}
	}
	if in.Deps, err = alerting.Dependencies(ctx, s.opt.Store, query, in.Hosts); err != nil {
		// without the metrics the guests of hypervisors are missing; the rest of the map still helps
		s.log.Warn("topology: dependencies incomplete", "err", err)
		if in.Deps, err = alerting.Dependencies(ctx, s.opt.Store, func(context.Context, string) ([]upstream.Sample, error) { return nil, nil }, in.Hosts); err != nil {
			return in, err
		}
	}
	if in.Devices, err = s.opt.Store.ListDevices(ctx); err != nil {
		return in, err
	}
	nbs, err := s.opt.Store.ListTopologyNeighbors(ctx)
	if err != nil {
		return in, err
	}
	for _, n := range nbs {
		in.Neighbors = append(in.Neighbors, topology.DeviceNeighbor{Tenant: n.Tenant, Device: n.Device, Site: n.Site, Neighbor: topology.Neighbor{
			Protocol: n.Protocol, LocalPort: n.LocalPort, ChassisID: n.ChassisID, PortID: n.PortID, PortDesc: n.PortDesc,
			SysName: n.SysName, SysDescr: n.SysDescr, MgmtAddr: n.MgmtAddr}})
	}
	// discovery results only help to match neighbours (chassis MAC, address): not needed without any, and only
	// devices seen in the last weeks
	if len(in.Neighbors) > 0 {
		if in.Discovered, err = s.opt.Store.ListDiscovered(ctx, store.DiscoveredQuery{SeenSince: in.Now.AddDate(0, 0, -30)}); err != nil {
			return in, err
		}
	}
	links, err := s.opt.Store.ListTopologyLinks(ctx)
	if err != nil {
		return in, err
	}
	for _, l := range links {
		in.Links = append(in.Links, topology.ManualLink{ID: l.ID, ATenant: l.ATenant, AHost: l.AHost, BTenant: l.BTenant, BHost: l.BHost, Label: l.Label})
	}
	pos, err := s.opt.Store.ListTopologyPositions(ctx)
	if err != nil {
		return in, err
	}
	for _, p := range pos {
		in.Positions = append(in.Positions, topology.Position{Node: p.Node, X: p.X, Y: p.Y})
	}
	if in.OpenAlerts, err = s.opt.Store.OpenAlerts(ctx); err != nil {
		return in, err
	}
	if in.Maintenance, err = s.opt.Store.MaintenanceSince(ctx, in.Now); err != nil {
		return in, err
	}
	in.Dismissed, err = s.opt.Store.TopologyDismissed(ctx)
	return in, err
}

// topologyWalkView is the last neighbour walk of a device (shown below the map).
type topologyWalkView struct {
	Device    string     `json:"device"`
	Tenant    string     `json:"tenant"`
	Collector string     `json:"collector"`
	WalkedAt  *time.Time `json:"walkedAt"`
	Error     string     `json:"error,omitempty"`
	Neighbors int        `json:"neighbors"`
}

// topologyTTL: how long a built map is shared by all requests. The map polls every 30 seconds; building it reads
// the dependencies (PromQL), neighbours and discovery results of all tenants, so it is built once for everyone and
// then limited per user. Changes made through the map (pins, links, suggestions, parents, neighbour reports)
// drop it at once.
const topologyTTL = 20 * time.Second

// topologyCache holds the last full (unscoped) map.
type topologyCache struct {
	mu    sync.Mutex
	at    time.Time
	graph topology.Graph
	walks []topologyWalkView
}

func (c *topologyCache) invalidate() {
	c.mu.Lock()
	c.at = time.Time{}
	c.mu.Unlock()
}

// fullTopology returns the map of all tenants, built at most once per topologyTTL (concurrent requests wait for one
// build instead of each running it).
func (s *Server) fullTopology(ctx context.Context) (topology.Graph, []topologyWalkView, error) {
	c := &s.topo
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.at.IsZero() && time.Since(c.at) < topologyTTL {
		return c.graph, c.walks, nil
	}
	in, err := s.topologyInput(ctx)
	if err != nil {
		return topology.Graph{}, nil, err
	}
	states, err := s.opt.Store.TopologyWalkStates(ctx)
	if err != nil {
		return topology.Graph{}, nil, err
	}
	walks := []topologyWalkView{}
	for _, d := range in.Devices {
		if !d.Enabled {
			continue
		}
		st := states[d.ID]
		walks = append(walks, topologyWalkView{Device: d.Name, Tenant: d.TenantSlug, Collector: d.Collector, WalkedAt: st.WalkedAt, Error: st.Error, Neighbors: st.Neighbors})
	}
	c.graph, c.walks, c.at = topology.Build(in), walks, time.Now()
	return c.graph, c.walks, nil
}

func (s *Server) getTopology(w http.ResponseWriter, r *http.Request) {
	full, all, err := s.fullTopology(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	sc := requestScope(r)
	g := topology.Project(full, sc.allows)
	walks := []topologyWalkView{}
	for _, wv := range all {
		if sc.allows(wv.Tenant) {
			walks = append(walks, wv)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": g.Nodes, "edges": g.Edges, "suggestions": g.Suggestions, "walks": walks})
}

// allowedNode checks a node ID of the map: a system or neighbour of a tenant the user may see.
func allowedNode(sc scope, id string) (string, bool) {
	tenant, ok := topology.NodeTenant(id)
	return tenant, ok && len(id) <= 600 && sc.allows(tenant)
}

func (s *Server) saveTopologyPositions(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Pin []struct {
			Node string  `json:"node"`
			X    float64 `json:"x"`
			Y    float64 `json:"y"`
		} `json:"pin"`
		Unpin []string `json:"unpin"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if len(req.Pin)+len(req.Unpin) > maxTopologyPins {
		fieldError(w, "pin", "too many positions")
		return
	}
	sc := requestScope(r)
	var set []store.TopologyPosition
	for _, p := range req.Pin {
		tenant, ok := allowedNode(sc, p.Node)
		if !ok {
			fieldError(w, "pin", "unknown node")
			return
		}
		if math.IsNaN(p.X) || math.IsNaN(p.Y) || math.Abs(p.X) > topologyCoordLimit || math.Abs(p.Y) > topologyCoordLimit {
			fieldError(w, "pin", "invalid position")
			return
		}
		set = append(set, store.TopologyPosition{Node: p.Node, Tenant: tenant, X: math.Round(p.X*10) / 10, Y: math.Round(p.Y*10) / 10})
	}
	for _, n := range req.Unpin {
		if _, ok := allowedNode(sc, n); !ok {
			fieldError(w, "unpin", "unknown node")
			return
		}
	}
	if err := s.opt.Store.SaveTopologyPositions(r.Context(), set, req.Unpin, currentUser(r).Username); err != nil {
		s.internalError(w, err)
		return
	}
	s.topo.invalidate()
	w.WriteHeader(http.StatusNoContent)
}

type systemInput struct {
	Tenant string `json:"tenant"`
	Host   string `json:"host"`
}

func (s *Server) createTopologyLink(w http.ResponseWriter, r *http.Request) {
	var req struct {
		A     systemInput `json:"a"`
		B     systemInput `json:"b"`
		Label string      `json:"label"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	req.Label = strings.TrimSpace(req.Label)
	if len(req.Label) > maxTopologyLabelLen || strings.ContainsAny(req.Label, "\r\n") {
		fieldError(w, "label", "at most 100 characters, one line")
		return
	}
	hosts, err := s.opt.Store.ListHosts(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	sc := requestScope(r)
	// a system the user may see (another tenant's system is "unknown", like a missing one)
	resolve := func(in systemInput) (store.HostRecord, bool) {
		for _, h := range hosts {
			if h.Tenant == in.Tenant && strings.EqualFold(h.Host, strings.TrimSpace(in.Host)) && sc.allows(h.Tenant) {
				return h, true
			}
		}
		return store.HostRecord{}, false
	}
	a, ok := resolve(req.A)
	if !ok {
		fieldError(w, "a", "unknown system")
		return
	}
	b, ok := resolve(req.B)
	if !ok {
		fieldError(w, "b", "unknown system")
		return
	}
	if a.ID == b.ID {
		fieldError(w, "b", "a link needs two systems")
		return
	}
	id, err := s.opt.Store.CreateTopologyLink(r.Context(), store.TopologyLink{ATenant: a.Tenant, AHost: a.Host, BTenant: b.Tenant, BHost: b.Host,
		Label: req.Label, CreatedBy: currentUser(r).Username})
	if err != nil {
		s.internalError(w, err)
		return
	}
	s.topo.invalidate()
	s.audit(r, "topology.link_created", a.Tenant+"/"+a.Host, map[string]any{"to": b.Tenant + "/" + b.Host})
	writeJSON(w, http.StatusOK, map[string]any{"id": id})
}

func (s *Server) deleteTopologyLink(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	l, err := s.opt.Store.TopologyLinkByID(r.Context(), id)
	sc := requestScope(r)
	if errors.Is(err, store.ErrNotFound) || (err == nil && (!sc.allows(l.ATenant) || !sc.allows(l.BTenant))) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	if err := s.opt.Store.DeleteTopologyLink(r.Context(), id); err != nil {
		s.internalError(w, err)
		return
	}
	s.topo.invalidate()
	s.audit(r, "topology.link_deleted", l.ATenant+"/"+l.AHost, map[string]any{"to": l.BTenant + "/" + l.BHost})
	w.WriteHeader(http.StatusNoContent)
}

// dismissTopologySuggestion hides a suggested dependency; confirming one sets the parent (PUT /hosts/{id}/parent).
func (s *Server) dismissTopologySuggestion(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Child  string `json:"child"`
		Parent string `json:"parent"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	sc := requestScope(r)
	tenant, ok := allowedNode(sc, req.Child)
	if !ok || !strings.HasPrefix(req.Child, "sys:") {
		fieldError(w, "child", "unknown system")
		return
	}
	if _, ok := allowedNode(sc, req.Parent); !ok || !strings.HasPrefix(req.Parent, "sys:") {
		fieldError(w, "parent", "unknown system")
		return
	}
	if err := s.opt.Store.DismissTopologySuggestion(r.Context(), req.Child, req.Parent, tenant, currentUser(r).Username); err != nil {
		s.internalError(w, err)
		return
	}
	s.topo.invalidate()
	s.audit(r, "topology.suggestion_dismissed", strings.TrimPrefix(req.Child, "sys:"), map[string]any{"parent": strings.TrimPrefix(req.Parent, "sys:")})
	w.WriteHeader(http.StatusNoContent)
}

// topologyTarget turns a device into a walk target with its decrypted credentials.
func (s *Server) topologyTarget(d store.Device) (topology.Target, error) {
	t := topology.Target{Device: d.ID, Name: d.Name, Address: d.Address}
	if len(d.Secret) > 0 {
		if err := s.opt.Vault.OpenRow(store.TableDevices, d.ID, d.Secret, &t.SNMP); err != nil {
			return t, err
		}
	}
	t.SNMP.Version = d.SNMPVersion
	return t, nil
}

// collectorTopologyClaim hands the devices of a site collector that are due for a neighbour walk to its runner.
func (s *Server) collectorTopologyClaim(w http.ResponseWriter, r *http.Request) {
	tenant, collector, ok := s.collectorCaller(w, r)
	if !ok {
		return
	}
	devices, err := s.opt.Store.ClaimTopologyWalks(r.Context(), tenant, collector, maxTopologyTargets)
	if err != nil {
		s.internalError(w, err)
		return
	}
	job := topology.Job{Targets: []topology.Target{}}
	for _, d := range devices {
		t, err := s.topologyTarget(d)
		if err != nil {
			s.log.Warn("topology: device credentials not decrypted", "device", d.ID, "err", err)
			_ = s.opt.Store.RecordTopologyWalk(r.Context(), d.ID, "credentials not readable", nil)
			continue
		}
		job.Targets = append(job.Targets, t)
	}
	writeJSON(w, http.StatusOK, job)
}

// collectorTopologyReport stores the neighbours a site collector read; only for devices it was handed.
func (s *Server) collectorTopologyReport(w http.ResponseWriter, r *http.Request) {
	tenant, collector, ok := s.collectorCaller(w, r)
	if !ok {
		return
	}
	var rep topology.Report
	if err := json.NewDecoder(io.LimitReader(r.Body, maxTopologyReport)).Decode(&rep); err != nil {
		apiError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	for _, res := range rep.Results {
		d, err := s.opt.Store.DeviceByID(r.Context(), res.Device)
		if errors.Is(err, store.ErrNotFound) || (err == nil && (d.TenantSlug != tenant || d.Collector != collector)) {
			continue // not this collector's device
		}
		if err != nil {
			s.internalError(w, err)
			return
		}
		if err := s.recordTopology(r.Context(), res); err != nil {
			s.internalError(w, err)
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

// recordTopology stores a walk result with every reported text cut to size.
func (s *Server) recordTopology(ctx context.Context, res topology.Result) error {
	var list []store.TopologyNeighbor
	for _, n := range res.Neighbors {
		if n.Protocol != topology.ProtoLLDP && n.Protocol != topology.ProtoCDP {
			continue
		}
		if len(list) >= 1024 {
			break
		}
		mgmt := ""
		if a, err := netip.ParseAddr(strings.TrimSpace(n.MgmtAddr)); err == nil {
			mgmt = a.String()
		}
		list = append(list, store.TopologyNeighbor{Protocol: n.Protocol, LocalPort: clip(n.LocalPort, 255), ChassisID: clip(n.ChassisID, 255),
			PortID: clip(n.PortID, 255), PortDesc: clip(n.PortDesc, 255), SysName: clip(n.SysName, 255), SysDescr: clip(n.SysDescr, 512), MgmtAddr: mgmt})
	}
	defer s.topo.invalidate()
	return s.opt.Store.RecordTopologyWalk(ctx, res.Device, clip(res.Error, 500), list)
}

// RunTopologyWalks reads the neighbours of the central collector's devices (site collectors read theirs, see
// collectorTopologyClaim). Read-only SNMP walks; addresses are checked by the network guard like package targets.
func (s *Server) RunTopologyWalks(ctx context.Context) {
	timer := time.NewTimer(2 * time.Minute)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		s.walkCentralDevices(ctx)
		timer.Reset(time.Minute)
	}
}

func (s *Server) walkCentralDevices(ctx context.Context) {
	devices, err := s.opt.Store.ClaimTopologyWalks(ctx, "", "", maxTopologyTargets)
	if err != nil {
		if ctx.Err() == nil {
			s.log.Warn("topology: devices not claimed", "err", err)
		}
		return
	}
	for _, d := range devices {
		res := topology.Result{Device: d.ID}
		if t, err := s.topologyTarget(d); err != nil {
			res.Error = "credentials not readable"
		} else {
			res = topology.Walk(ctx, t, s.checkTopologyHost)
		}
		if ctx.Err() != nil {
			return
		}
		if err := s.recordTopology(ctx, res); err != nil {
			s.log.Warn("topology: walk not recorded", "device", d.Name, "err", err)
		}
	}
}

// checkTopologyHost resolves a device address and refuses blocked ones (stack, loopback, metadata).
func (s *Server) checkTopologyHost(ctx context.Context, host string) (string, error) {
	addr, err := netip.ParseAddr(host)
	if err != nil {
		addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil || len(addrs) == 0 {
			return "", errors.New("address not resolvable")
		}
		addr = addrs[0]
	}
	addr = addr.Unmap()
	if s.opt.NetGuard != nil {
		if err := s.opt.NetGuard.Check(addr); err != nil {
			return "", err
		}
	}
	return addr.String(), nil
}
