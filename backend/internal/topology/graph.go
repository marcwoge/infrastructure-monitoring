// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package topology

import (
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"ironwatch/internal/alerting"
	"ironwatch/internal/store"
)

// Node kinds.
const (
	KindSystem   = "system"   // a system of the host registry
	KindNeighbor = "neighbor" // seen by LLDP/CDP but not monitored
	KindExternal = "external" // a system of a tenant the user may not see (no details)
)

// Edge sources: neighbour protocols, the dependency sources of package alerting and links drawn by hand.
const (
	SourceLink   = "link"   // drawn by hand
	SourceParent = "parent" // dependency set by an administrator (alerting.DepManual)
)

// Node statuses.
const (
	StatusOK          = "ok"
	StatusWarning     = "warning"
	StatusCritical    = "critical"
	StatusDown        = "down"
	StatusMaintenance = "maintenance"
	StatusUnknown     = "unknown"
)

// Node is a system or device on the map.
type Node struct {
	ID     string   `json:"id"`
	Kind   string   `json:"kind"`
	Tenant string   `json:"tenant,omitempty"`
	Name   string   `json:"name,omitempty"`
	Site   string   `json:"site,omitempty"`
	Type   string   `json:"type,omitempty"` // linux, windows, network, … (the system's OS), "" for others
	HostID int64    `json:"hostId,omitempty"`
	Status string   `json:"status"`
	Detail string   `json:"detail,omitempty"` // neighbours: system description, vendor or address
	X      *float64 `json:"x,omitempty"`      // pinned position
	Y      *float64 `json:"y,omitempty"`
}

// Edge is a link between two nodes.
type Edge struct {
	ID       string   `json:"id"`
	From     string   `json:"from"`
	To       string   `json:"to"` // dependencies: from the dependent system to the one it depends on
	Sources  []string `json:"sources"`
	FromPort string   `json:"fromPort,omitempty"`
	ToPort   string   `json:"toPort,omitempty"`
	Label    string   `json:"label,omitempty"`
	LinkID   int64    `json:"linkId,omitempty"` // drawn by hand: the link to delete
}

// Suggestion is a dependency that discovered links suggest: the child is connected to a network device and has
// no parent yet. It changes nothing until an administrator confirms it.
type Suggestion struct {
	ChildID      string `json:"child"`
	ChildHostID  int64  `json:"childHostId"`
	ParentID     string `json:"parent"`
	ParentTenant string `json:"parentTenant"`
	ParentHost   string `json:"parentHost"`
	Via          string `json:"via"` // lldp or cdp
}

// Graph is the topology map.
type Graph struct {
	Nodes       []Node       `json:"nodes"`
	Edges       []Edge       `json:"edges"`
	Suggestions []Suggestion `json:"suggestions"`
}

// DeviceNeighbor is a neighbour reported by a polled device.
type DeviceNeighbor struct {
	Tenant, Device, Site string
	Neighbor
}

// ManualLink is a link drawn by hand between two systems.
type ManualLink struct {
	ID             int64
	ATenant, AHost string
	BTenant, BHost string
	Label          string
}

// Position is a pinned node position.
type Position struct {
	Node string
	X, Y float64
}

// Input is everything the map is built from.
type Input struct {
	Hosts       []store.HostRecord
	Deps        map[alerting.SystemKey]alerting.Parent
	Devices     []store.Device
	Neighbors   []DeviceNeighbor
	Discovered  []store.DiscoveredDevice
	Links       []ManualLink
	Positions   []Position
	OpenAlerts  []store.Alert
	Maintenance []store.MaintenanceWindow
	Dismissed   map[string]bool // "child|parent" node IDs
	Now         time.Time
}

// SystemID is the node ID of a system of the host registry.
func SystemID(tenant, host string) string { return "sys:" + tenant + "/" + strings.ToLower(host) }

// NeighborID is the node ID of an unmonitored neighbour seen by a device of the tenant.
func NeighborID(tenant, name string) string { return "nb:" + tenant + "/" + strings.ToLower(name) }

// NodeTenant returns the tenant a node ID belongs to (for system and neighbour IDs).
func NodeTenant(id string) (string, bool) {
	kind, rest, ok := strings.Cut(id, ":")
	if !ok || (kind != "sys" && kind != "nb") {
		return "", false
	}
	tenant, name, ok := strings.Cut(rest, "/")
	return tenant, ok && tenant != "" && name != ""
}

// Build assembles the full map (all tenants); Project limits it to what a user may see.
func Build(in Input) Graph {
	g := &builder{nodes: map[string]*Node{}, edges: map[string]*Edge{}, ports: map[string]map[string]string{}}
	byName := map[string][]store.HostRecord{}
	hostByKey := map[string]store.HostRecord{}
	for _, h := range in.Hosts {
		n := strings.ToLower(h.Host)
		byName[n] = append(byName[n], h)
		if short, _, ok := strings.Cut(n, "."); ok {
			byName[short] = append(byName[short], h)
		}
		hostByKey[SystemID(h.Tenant, h.Host)] = h
	}
	// find resolves a name (also a short name or FQDN) to the one system of the tenant with it; neighbours are
	// never matched to another tenant's systems (names repeat across tenants)
	find := func(name, tenant string) (store.HostRecord, bool) {
		n := strings.ToLower(strings.TrimSpace(name))
		if n == "" {
			return store.HostRecord{}, false
		}
		cands := byName[n]
		if len(cands) == 0 {
			if short, _, ok := strings.Cut(n, "."); ok {
				cands = byName[short]
			}
		}
		var same []store.HostRecord
		for _, c := range cands {
			if c.Tenant == tenant {
				same = append(same, c)
			}
		}
		if len(same) == 1 {
			return same[0], true
		}
		return store.HostRecord{}, false
	}

	// statuses
	down := alerting.DownSystems(in.Hosts, in.OpenAlerts, in.Now)
	worst := map[alerting.SystemKey]string{}
	for _, a := range in.OpenAlerts {
		if a.Status == "resolved" || a.Host == "" {
			continue
		}
		k := alerting.SystemKey{Tenant: a.Tenant, Host: strings.ToLower(a.Host)}
		if a.Severity == "critical" || worst[k] == "" {
			worst[k] = a.Severity
		}
	}
	for _, h := range in.Hosts {
		k := alerting.SystemKey{Tenant: h.Tenant, Host: strings.ToLower(h.Host)}
		st := StatusOK
		switch {
		case store.InMaintenance(in.Maintenance, h.Tenant, h.Site, h.Host, in.Now):
			st = StatusMaintenance
		case down[k]:
			st = StatusDown
		case worst[k] == "critical":
			st = StatusCritical
		case worst[k] != "":
			st = StatusWarning
		}
		g.node(Node{ID: SystemID(h.Tenant, h.Host), Kind: KindSystem, Tenant: h.Tenant, Name: h.Host, Site: h.Site,
			Type: h.OS, HostID: h.ID, Status: st})
	}

	// dependencies: hypervisor → guest, site collector → device, set by an administrator
	for child, p := range in.Deps {
		from := SystemID(child.Tenant, child.Host)
		to := SystemID(p.Tenant, p.Host)
		if g.nodes[from] == nil || g.nodes[to] == nil {
			continue
		}
		src := p.Source
		if src == alerting.DepManual {
			src = SourceParent
		}
		g.edge(from, to, src, "", "", "", 0)
	}

	// neighbours: resolved to a system by name, management address or chassis MAC (via network discovery)
	byAddr := map[string]store.HostRecord{}
	for _, d := range in.Devices {
		host, _, err := SplitAddress(d.Address)
		if err != nil {
			continue
		}
		if h, ok := hostByKey[SystemID(d.TenantSlug, d.Name)]; ok {
			if a, err := netip.ParseAddr(host); err == nil {
				byAddr[d.TenantSlug+"|"+a.String()] = h
			}
		}
	}
	type disc struct{ name, ip, vendor string }
	byMAC := map[string]disc{}
	byIP := map[string]disc{}
	for _, d := range in.Discovered {
		name := d.SNMPName
		if name == "" {
			name = d.Hostname
		}
		v := disc{name: name, ip: d.IP, vendor: d.Vendor}
		if d.MAC != "" {
			byMAC[d.Tenant+"|"+d.MAC] = v
		}
		byIP[d.Tenant+"|"+d.IP] = v
	}
	resolve := func(n DeviceNeighbor) (string, bool) {
		if h, ok := find(n.SysName, n.Tenant); ok {
			return SystemID(h.Tenant, h.Host), true
		}
		addrs := []string{n.MgmtAddr}
		if a, err := netip.ParseAddr(n.ChassisID); err == nil {
			addrs = append(addrs, a.String())
		}
		if mac := NormalizeMAC(n.ChassisID); mac != "" {
			if d, ok := byMAC[n.Tenant+"|"+mac]; ok {
				if h, ok := find(d.name, n.Tenant); ok {
					return SystemID(h.Tenant, h.Host), true
				}
				addrs = append(addrs, d.ip)
			}
		}
		for _, a := range addrs {
			if a == "" {
				continue
			}
			if h, ok := byAddr[n.Tenant+"|"+a]; ok {
				return SystemID(h.Tenant, h.Host), true
			}
			if d, ok := byIP[n.Tenant+"|"+a]; ok {
				if h, ok := find(d.name, n.Tenant); ok {
					return SystemID(h.Tenant, h.Host), true
				}
			}
		}
		return "", false
	}
	for _, n := range in.Neighbors {
		from := SystemID(n.Tenant, n.Device)
		if g.nodes[from] == nil {
			continue // the device has no metrics (yet)
		}
		to, ok := resolve(n)
		if !ok {
			name := n.SysName
			if name == "" {
				name = n.ChassisID
			}
			if name == "" {
				continue
			}
			to = NeighborID(n.Tenant, name)
			if g.nodes[to] == nil {
				detail := n.SysDescr
				if mac := NormalizeMAC(n.ChassisID); mac != "" && detail == "" {
					detail = byMAC[n.Tenant+"|"+mac].vendor
				}
				if detail == "" {
					detail = n.MgmtAddr
				}
				g.node(Node{ID: to, Kind: KindNeighbor, Tenant: n.Tenant, Name: name, Site: n.Site, Status: StatusUnknown, Detail: detail})
			}
		}
		if to == from {
			continue
		}
		port := n.PortDesc
		if n.PortID != "" && !looksLikeMAC(n.PortID) {
			port = n.PortID
		}
		g.edge(from, to, n.Protocol, n.LocalPort, port, "", 0)
	}

	for _, l := range in.Links {
		a, b := SystemID(l.ATenant, l.AHost), SystemID(l.BTenant, l.BHost)
		if g.nodes[a] == nil || g.nodes[b] == nil {
			continue
		}
		g.edge(a, b, SourceLink, "", "", l.Label, l.ID)
	}

	for _, p := range in.Positions {
		if n := g.nodes[p.Node]; n != nil {
			x, y := p.X, p.Y
			n.X, n.Y = &x, &y
		}
	}

	out := Graph{Nodes: []Node{}, Edges: []Edge{}, Suggestions: []Suggestion{}}
	for _, n := range g.nodes {
		out.Nodes = append(out.Nodes, *n)
	}
	sort.Slice(out.Nodes, func(i, j int) bool { return out.Nodes[i].ID < out.Nodes[j].ID })
	for key, e := range g.edges {
		sort.Strings(e.Sources)
		e.FromPort, e.ToPort = g.ports[key][e.From], g.ports[key][e.To]
		out.Edges = append(out.Edges, *e)
	}
	sort.Slice(out.Edges, func(i, j int) bool { return out.Edges[i].ID < out.Edges[j].ID })

	// suggestions: a system without a parent that LLDP/CDP shows linked to a network device of its tenant; one
	// suggestion per such device (an administrator picks one). Never a device that already depends, directly or
	// through others, on the system (e.g. a switch polled by the site collector that would be its child): confirming
	// it would close a cycle in which no outage is notified.
	isNetwork := func(id string) bool { h, ok := hostByKey[id]; return ok && h.OS == "network" }
	cands := map[string][]Suggestion{}
	for _, e := range out.Edges {
		via := ""
		for _, s := range e.Sources {
			if s == ProtoLLDP || s == ProtoCDP {
				via = s
				break
			}
		}
		if via == "" {
			continue
		}
		child, parent := e.From, e.To
		if isNetwork(child) == isNetwork(parent) {
			continue // switch to switch, or no network device: the direction is unknown
		}
		if isNetwork(child) {
			child, parent = parent, child
		}
		ch, okc := hostByKey[child]
		ph, okp := hostByKey[parent]
		if !okc || !okp || ch.Tenant != ph.Tenant || in.Dismissed[child+"|"+parent] {
			continue
		}
		childKey := alerting.SystemKey{Tenant: ch.Tenant, Host: strings.ToLower(ch.Host)}
		if _, has := in.Deps[childKey]; has {
			continue
		}
		if alerting.Reaches(in.Deps, alerting.SystemKey{Tenant: ph.Tenant, Host: ph.Host}, childKey) {
			continue
		}
		cands[child] = append(cands[child], Suggestion{ChildID: child, ChildHostID: ch.ID, ParentID: parent,
			ParentTenant: ph.Tenant, ParentHost: ph.Host, Via: via})
	}
	for _, list := range cands {
		out.Suggestions = append(out.Suggestions, list...)
	}
	sort.Slice(out.Suggestions, func(i, j int) bool {
		a, b := out.Suggestions[i], out.Suggestions[j]
		return a.ChildID+"|"+a.ParentID < b.ChildID+"|"+b.ParentID
	})
	return out
}

type builder struct {
	nodes map[string]*Node
	edges map[string]*Edge
	ports map[string]map[string]string // edge → node → port
}

func (g *builder) node(n Node) { g.nodes[n.ID] = &n }

// edge adds a link or merges it into the existing link between the two nodes (neighbour links are reported by
// both ends; a dependency and a cable may connect the same systems). fromPort is the port of the reporting end;
// the port the neighbour advertises (toPort) fills in only what its own report does not say.
func (g *builder) edge(from, to, source, fromPort, toPort, label string, linkID int64) {
	a, b := from, to
	if b < a {
		a, b = b, a
	}
	key := a + "~" + b
	if source == SourceLink {
		key += "~link" + strconv.FormatInt(linkID, 10) // several hand-drawn links are kept apart
	}
	e := g.edges[key]
	if e == nil {
		e = &Edge{ID: key, From: from, To: to}
		g.edges[key] = e
		g.ports[key] = map[string]string{}
	}
	if !contains(e.Sources, source) {
		e.Sources = append(e.Sources, source)
	}
	// dependencies keep their direction (child → parent)
	if isDependency(source) && e.From != from {
		e.From, e.To = e.To, e.From
	}
	if fromPort != "" {
		g.ports[key][from] = fromPort
	}
	if toPort != "" && g.ports[key][to] == "" {
		g.ports[key][to] = toPort
	}
	if label != "" {
		e.Label = label
	}
	if linkID != 0 {
		e.LinkID = linkID
	}
}

func isDependency(source string) bool {
	return source == alerting.DepProxmox || source == alerting.DepVSphere || source == alerting.DepCollector || source == SourceParent
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// Project limits the map to the tenants a user may see. Systems of other tenants that are linked to a visible one
// become anonymous external nodes (no name, tenant, status or port); links between hidden nodes are dropped, and
// so are suggestions involving them.
func Project(g Graph, allows func(tenant string) bool) Graph {
	out := Graph{Nodes: []Node{}, Edges: []Edge{}, Suggestions: []Suggestion{}}
	visible := map[string]bool{}
	for _, n := range g.Nodes {
		if allows(n.Tenant) {
			visible[n.ID] = true
			out.Nodes = append(out.Nodes, n)
		}
	}
	ext := 0
	for _, e := range g.Edges {
		vf, vt := visible[e.From], visible[e.To]
		switch {
		case vf && vt:
			out.Edges = append(out.Edges, e)
		case vf || vt:
			ext++
			id := "ext:" + strconv.Itoa(ext)
			out.Nodes = append(out.Nodes, Node{ID: id, Kind: KindExternal, Status: StatusUnknown})
			ne := Edge{From: e.From, To: e.To, Sources: e.Sources, FromPort: e.FromPort, ToPort: e.ToPort}
			if vf {
				ne.To, ne.ToPort = id, ""
			} else {
				ne.From, ne.FromPort = id, ""
			}
			ne.ID = ne.From + "~" + ne.To
			out.Edges = append(out.Edges, ne)
		}
	}
	for _, s := range g.Suggestions {
		if visible[s.ChildID] && visible[s.ParentID] {
			out.Suggestions = append(out.Suggestions, s)
		}
	}
	return out
}
