// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"ironwatch/internal/extensions"
	"ironwatch/internal/store"
)

// Dashboards users build in the web UI. They use the panel model of the dashboards in extension packages
// (extensions.Panel), are evaluated by the same code (evalPanels) and can be exported as and imported from a
// package. Tenant isolation: the data of a dashboard is always restricted to the tenants of the user looking at it
// (and, for a dashboard of one tenant, to that tenant), applied to every series selector when the queries run – a
// query in a panel cannot widen it.

const (
	maxDashboardPanels  = 40
	maxPanelQuery       = 4000
	maxPanelSeries      = 10
	maxPanelColumns     = 12
	maxDashboardTitle   = 120
	maxGuidedHosts      = 50
	maxImportDashboards = 20
)

// customPanel is a panel of a user's dashboard: a package panel plus, when built with the guided editor, the
// choices it was built from (the server derives the queries from them).
type customPanel struct {
	extensions.Panel
	Guided *guidedPanel `json:"guided,omitempty"`
}

// guidedPanel describes a panel picked in the guided editor: a metric of the catalog, the systems (host names,
// none = all the user may see) and how the systems are combined ("" = one series/row per system).
type guidedPanel struct {
	Metric string   `json:"metric"`
	Hosts  []string `json:"hosts,omitempty"`
	Agg    string   `json:"agg,omitempty"` // "", avg, max, min, sum
}

// guidedMetric is a metric of the guided editor; query returns one series per system (tenant, site, host), with
// sel (e.g. host=~"…", may be empty) added to every series selector.
type guidedMetric struct {
	ID    string          `json:"id"`
	Name  extensions.Text `json:"name"`
	Unit  string          `json:"unit,omitempty"`
	query func(sel string) string
}

// guidedSel builds a series selector from fixed matchers and the guided selection.
func guidedSel(metric, matchers, sel string) string {
	parts := []string{}
	for _, p := range []string{matchers, sel} {
		if p != "" {
			parts = append(parts, p)
		}
	}
	if len(parts) == 0 {
		return metric
	}
	return metric + "{" + strings.Join(parts, ",") + "}"
}

var guidedMetrics = []guidedMetric{
	{ID: "cpu", Name: extensions.Text{"en": "CPU usage", "de": "CPU-Auslastung"}, Unit: "%", query: func(f string) string {
		return `100 * (1 - avg by (tenant, site, host) (rate(` + guidedSel("node_cpu_seconds_total", `mode="idle"`, f) + `[$window])))
  or 100 * (1 - avg by (tenant, site, host) (rate(` + guidedSel("windows_cpu_time_total", `mode="idle"`, f) + `[$window])))`
	}},
	{ID: "memory", Name: extensions.Text{"en": "Memory usage", "de": "Speicherauslastung"}, Unit: "%", query: func(f string) string {
		return `100 * (1 - max by (tenant, site, host) (` + guidedSel("node_memory_MemAvailable_bytes", "", f) + `) / max by (tenant, site, host) (` + guidedSel("node_memory_MemTotal_bytes", "", f) + `))
  or 100 * (1 - max by (tenant, site, host) (` + guidedSel("windows_memory_available_bytes", "", f) + `) / max by (tenant, site, host) (` + guidedSel("windows_memory_physical_total_bytes", "", f) + `))`
	}},
	{ID: "disk", Name: extensions.Text{"en": "Disk usage (fullest volume)", "de": "Plattenbelegung (vollstes Volume)"}, Unit: "%", query: func(f string) string {
		return `max by (tenant, site, host) (100 * (1 - ` + guidedSel("node_filesystem_avail_bytes", fsFilter, f) + ` / ` + guidedSel("node_filesystem_size_bytes", "", f) + `))
  or max by (tenant, site, host) (100 * (1 - ` + guidedSel("windows_logical_disk_free_bytes", `volume!~"HarddiskVolume.*|_Total"`, f) + ` / ` + guidedSel("windows_logical_disk_size_bytes", "", f) + `))`
	}},
	{ID: "disk_io", Name: extensions.Text{"en": "Disk busy", "de": "Plattenaktivität"}, Unit: "%", query: func(f string) string {
		return `100 * max by (tenant, site, host) (rate(` + guidedSel("node_disk_io_time_seconds_total", `device!~"loop.*|ram.*|fd.*|sr.*|zram.*|nbd.*"`, f) + `[$window]))
  or 100 * (1 - min by (tenant, site, host) (rate(` + guidedSel("windows_logical_disk_idle_seconds_total", `volume!~"HarddiskVolume.*|_Total"`, f) + `[$window])))`
	}},
	{ID: "load1", Name: extensions.Text{"en": "Load (1 min)", "de": "Last (1 min)"}, query: func(f string) string {
		return `max by (tenant, site, host) (` + guidedSel("node_load1", "", f) + `)`
	}},
	{ID: "net_in", Name: extensions.Text{"en": "Network in", "de": "Netzwerk eingehend"}, Unit: "bps", query: func(f string) string {
		return `8 * sum by (tenant, site, host) (rate(` + guidedSel("node_network_receive_bytes_total", netDevFilter, f) + `[$window]))
  or 8 * sum by (tenant, site, host) (rate(` + guidedSel("windows_net_bytes_received_total", winNicFilter, f) + `[$window]))`
	}},
	{ID: "net_out", Name: extensions.Text{"en": "Network out", "de": "Netzwerk ausgehend"}, Unit: "bps", query: func(f string) string {
		return `8 * sum by (tenant, site, host) (rate(` + guidedSel("node_network_transmit_bytes_total", netDevFilter, f) + `[$window]))
  or 8 * sum by (tenant, site, host) (rate(` + guidedSel("windows_net_bytes_sent_total", winNicFilter, f) + `[$window]))`
	}},
	{ID: "uptime", Name: extensions.Text{"en": "Uptime", "de": "Laufzeit"}, Unit: "duration", query: func(f string) string {
		return `max by (tenant, site, host) (time() - ` + guidedSel("node_boot_time_seconds", "", f) + `)
  or max by (tenant, site, host) (time() - ` + guidedSel("windows_system_boot_time_timestamp_seconds", "", f) + `)`
	}},
}

func guidedMetricByID(id string) (guidedMetric, bool) {
	for _, gm := range guidedMetrics {
		if gm.ID == id {
			return gm, true
		}
	}
	return guidedMetric{}, false
}

// hostSelector restricts the guided queries to the chosen systems ("" = all).
func hostSelector(hosts []string) string {
	if len(hosts) == 0 {
		return ""
	}
	parts := make([]string, len(hosts))
	for i, h := range hosts {
		parts[i] = regexp.QuoteMeta(h)
	}
	return "host=~" + strconv.Quote("^("+strings.Join(parts, "|")+")$")
}

// build derives the queries of a guided panel; it fails for unknown metrics or aggregations.
func (gp *guidedPanel) build(p *extensions.Panel) error {
	gm, ok := guidedMetricByID(gp.Metric)
	if !ok {
		return fmt.Errorf("unknown metric")
	}
	switch gp.Agg {
	case "", "avg", "max", "min", "sum":
	default:
		return fmt.Errorf("aggregation: avg, max, min or sum")
	}
	if len(gp.Hosts) > maxGuidedHosts {
		return fmt.Errorf("at most %d systems", maxGuidedHosts)
	}
	for _, h := range gp.Hosts {
		if h == "" || len(h) > 253 {
			return fmt.Errorf("invalid system")
		}
	}
	q := gm.query(hostSelector(gp.Hosts))
	agg := gp.Agg
	if p.Type == "stat" && agg == "" {
		agg = "avg" // one number
	}
	if agg != "" {
		q = agg + "(" + q + ")"
	}
	p.Unit = gm.Unit
	if len(p.Title) == 0 || p.Title.Get("en") == "" {
		p.Title = gm.Name
	}
	p.Series, p.Query, p.Columns = nil, "", nil
	switch p.Type {
	case "chart":
		if agg == "" {
			p.Series = []extensions.ChartSeries{{Query: q, Label: "host"}}
		} else {
			p.Series = []extensions.ChartSeries{{Name: gm.Name, Query: q}}
		}
	case "stat":
		p.Query = q
	case "table":
		p.Query = q
		p.Columns = []extensions.Column{
			{Label: extensions.Text{"en": "System", "de": "System"}, Field: "host"},
			{Label: extensions.Text{"en": "Tenant", "de": "Mandant"}, Field: "tenant"},
			{Label: gm.Name, Field: "value"},
		}
		if agg != "" {
			p.Columns = p.Columns[2:]
		}
	}
	return nil
}

// checkPanels derives the queries of guided panels and checks all panels with the rules of package dashboards
// (so every dashboard can be exported as a package), plus size limits.
func checkPanels(title string, panels []customPanel) error {
	if len(panels) > maxDashboardPanels {
		return fmt.Errorf("at most %d panels", maxDashboardPanels)
	}
	for i := range panels {
		p := &panels[i]
		if p.Guided != nil {
			if err := p.Guided.build(&p.Panel); err != nil {
				return fmt.Errorf("panels[%d]: %v", i, err)
			}
		}
		if p.Width != 0 && p.Width != 1 && p.Width != 2 {
			return fmt.Errorf("panels[%d].width: 1 or 2", i)
		}
		if len(p.Series) > maxPanelSeries || len(p.Columns) > maxPanelColumns {
			return fmt.Errorf("panels[%d]: at most %d series and %d columns", i, maxPanelSeries, maxPanelColumns)
		}
		long := len(p.Query) > maxPanelQuery
		for _, s := range p.Series {
			long = long || len(s.Query) > maxPanelQuery
		}
		if long {
			return fmt.Errorf("panels[%d]: queries up to %d characters", i, maxPanelQuery)
		}
	}
	if len(panels) == 0 {
		return nil
	}
	man := dashboardManifest(title, panels)
	if err := man.Validate(); err != nil {
		var ve *extensions.ValidationError
		if errors.As(err, &ve) {
			return errors.New(strings.ReplaceAll(strings.Join(ve.Problems, "; "), "dashboards[0].", ""))
		}
		return err
	}
	return nil
}

func packagePanels(panels []customPanel) []extensions.Panel {
	out := make([]extensions.Panel, len(panels))
	for i, p := range panels {
		out[i] = p.Panel
	}
	return out
}

var slugChars = regexp.MustCompile(`[^a-z0-9]+`)

// dashboardManifest wraps a dashboard into an extension package (export, and the checks of checkPanels).
func dashboardManifest(title string, panels []customPanel) *extensions.Manifest {
	slug := strings.Trim(slugChars.ReplaceAllString(strings.ToLower(title), "-"), "-")
	id := "dashboard"
	if slug != "" {
		id = "dashboard-" + slug
	}
	if len(id) > 63 {
		id = strings.TrimRight(id[:63], "-")
	}
	return &extensions.Manifest{
		Ironwatch: extensions.FormatVersion, ID: id, Version: "1.0.0", Name: extensions.Text{"en": title},
		Dashboards: []extensions.Dashboard{{ID: "main", Title: extensions.Text{"en": title}, Panels: packagePanels(panels)}},
	}
}

// ---------- access ----------

func canWriteDashboards(u store.User) bool {
	return u.Role == store.RoleAdmin || u.Role == store.RoleOperator
}

func ownsDashboard(u store.User, d store.Dashboard) bool {
	return d.OwnerID != nil && *d.OwnerID == u.ID
}

// dashboardVisible: own dashboards, and shared ones of all users or of a tenant the user may see.
func dashboardVisible(u store.User, d store.Dashboard) bool {
	if ownsDashboard(u, d) {
		return true
	}
	if !d.Shared {
		return false
	}
	return d.Tenant == "" || userScope(u).allows(d.Tenant)
}

// dashboardEditable: operators edit their own dashboards, admins also every shared one.
func dashboardEditable(u store.User, d store.Dashboard) bool {
	if !canWriteDashboards(u) || !dashboardVisible(u, d) {
		return false
	}
	return ownsDashboard(u, d) || u.Role == store.RoleAdmin
}

// dashboardFilter restricts the queries of a dashboard to what the viewing user may see: their tenants, and for a
// dashboard of one tenant only that tenant (nothing if the user may not see it).
func dashboardFilter(u store.User, tenant string) string {
	sc := userScope(u)
	if tenant == "" {
		return scopeFilter(sc)
	}
	if !sc.allows(tenant) {
		return labelFilter("tenant", "__none__")
	}
	return labelFilter("tenant", tenant)
}

// loadDashboard answers 404 for dashboards the user may not see.
func (s *Server) loadDashboard(w http.ResponseWriter, r *http.Request) (store.Dashboard, bool) {
	id, ok := pathID(w, r)
	if !ok {
		return store.Dashboard{}, false
	}
	d, err := s.opt.Store.GetDashboard(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !dashboardVisible(currentUser(r), d)) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return d, false
	}
	if err != nil {
		s.internalError(w, err)
		return d, false
	}
	return d, true
}

// ---------- handlers ----------

type dashboardView struct {
	store.Dashboard
	CanEdit bool `json:"canEdit"`
	Own     bool `json:"own"`
	// ConfigHidden: the queries and chosen systems are not shown (see configVisible); the data is.
	ConfigHidden bool `json:"configHidden"`
}

// configVisible: the configuration of a dashboard (queries, chosen systems) may name systems of tenants the user
// may not see – a dashboard shared with all users, or one a user without restriction built for a tenant. Users
// restricted to some tenants see it only for their own dashboards; the evaluated data is restricted anyway.
func configVisible(u store.User, d store.Dashboard) bool {
	return ownsDashboard(u, d) || userScope(u).all
}

// dashboardViewFor returns the dashboard as the user may see it.
func dashboardViewFor(u store.User, d store.Dashboard) dashboardView {
	v := dashboardView{Dashboard: d, CanEdit: dashboardEditable(u, d), Own: ownsDashboard(u, d)}
	if !configVisible(u, d) && d.Panels != nil {
		v.ConfigHidden = true
		var panels []customPanel
		if json.Unmarshal(d.Panels, &panels) == nil {
			for i := range panels {
				p := &panels[i]
				p.Query = ""
				for j := range p.Series {
					p.Series[j].Query = ""
				}
				if p.Guided != nil {
					p.Guided.Hosts = nil
				}
			}
			v.Panels, _ = json.Marshal(panels)
		} else {
			v.Panels = json.RawMessage("[]")
		}
	}
	return v
}

func (s *Server) listDashboards(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	list, err := s.opt.Store.ListDashboards(r.Context(), u.ID)
	if err != nil {
		s.internalError(w, err)
		return
	}
	out := []dashboardView{}
	for _, d := range list {
		if dashboardVisible(u, d) {
			d.Panels = nil
			out = append(out, dashboardViewFor(u, d))
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"dashboards": out, "canCreate": canWriteDashboards(u)})
}

// dashboardMeta returns what the editor offers: the metrics of the guided editor and the tenants the user may
// share with.
func (s *Server) dashboardMeta(w http.ResponseWriter, r *http.Request) {
	type tenantRef struct {
		Slug string `json:"slug"`
		Name string `json:"name"`
	}
	sc := requestScope(r)
	ts, err := s.opt.Store.ListTenants(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	tenants := []tenantRef{}
	for _, t := range ts {
		if sc.allows(t.Slug) {
			tenants = append(tenants, tenantRef{Slug: t.Slug, Name: t.Name})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"metrics": guidedMetrics, "tenants": tenants, "allTenants": sc.all})
}

func (s *Server) getDashboard(w http.ResponseWriter, r *http.Request) {
	d, ok := s.loadDashboard(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, dashboardViewFor(currentUser(r), d))
}

type dashboardInput struct {
	Title  string        `json:"title"`
	Tenant string        `json:"tenant"`
	Shared bool          `json:"shared"`
	Panels []customPanel `json:"panels"`
}

// checkDashboardInput validates the input and derives the queries of guided panels.
func (s *Server) checkDashboardInput(w http.ResponseWriter, r *http.Request, in *dashboardInput) bool {
	in.Title = strings.TrimSpace(in.Title)
	if in.Title == "" || utf8.RuneCountInString(in.Title) > maxDashboardTitle {
		fieldError(w, "title", fmt.Sprintf("1-%d characters", maxDashboardTitle))
		return false
	}
	if !s.checkDashboardTenant(w, r, in.Tenant, in.Shared) {
		return false
	}
	if in.Panels == nil {
		in.Panels = []customPanel{}
	}
	if err := checkPanels(in.Title, in.Panels); err != nil {
		fieldError(w, "panels", err.Error())
		return false
	}
	return true
}

// checkDashboardTenant: the tenant must exist and be one the user may see; users restricted to some tenants share
// only with one of them (not with all users).
func (s *Server) checkDashboardTenant(w http.ResponseWriter, r *http.Request, tenant string, shared bool) bool {
	sc := requestScope(r)
	if tenant == "" {
		if shared && !sc.all {
			fieldError(w, "tenant", "choose one of your tenants to share with")
			return false
		}
		return true
	}
	if !sc.allows(tenant) {
		fieldError(w, "tenant", "unknown tenant")
		return false
	}
	ts, err := s.opt.Store.ListTenants(r.Context())
	if err != nil {
		s.internalError(w, err)
		return false
	}
	for _, t := range ts {
		if t.Slug == tenant {
			return true
		}
	}
	fieldError(w, "tenant", "unknown tenant")
	return false
}

func (s *Server) createDashboard(w http.ResponseWriter, r *http.Request) {
	var in dashboardInput
	if !decodeJSON(w, r, &in) || !s.checkDashboardInput(w, r, &in) {
		return
	}
	u := currentUser(r)
	panels, _ := json.Marshal(in.Panels)
	id, err := s.opt.Store.CreateDashboard(r.Context(), store.Dashboard{OwnerID: &u.ID, Title: in.Title, Tenant: in.Tenant, Shared: in.Shared, Panels: panels})
	if err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "dashboard.created", in.Title, map[string]any{"id": id, "tenant": in.Tenant, "shared": in.Shared})
	s.respondDashboard(w, r, id, http.StatusCreated)
}

func (s *Server) respondDashboard(w http.ResponseWriter, r *http.Request, id int64, status int) {
	d, err := s.opt.Store.GetDashboard(r.Context(), id)
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, status, dashboardViewFor(currentUser(r), d))
}

func (s *Server) updateDashboard(w http.ResponseWriter, r *http.Request) {
	d, ok := s.loadDashboard(w, r)
	if !ok {
		return
	}
	if !dashboardEditable(currentUser(r), d) {
		apiError(w, http.StatusForbidden, "forbidden", "")
		return
	}
	var in dashboardInput
	if !decodeJSON(w, r, &in) || !s.checkDashboardInput(w, r, &in) {
		return
	}
	d.Title, d.Tenant, d.Shared = in.Title, in.Tenant, in.Shared
	if d.OwnerID == nil {
		// the owner was deleted: the editing admin takes the dashboard over (else it could not be found again
		// once it is no longer shared)
		u := currentUser(r)
		d.OwnerID = &u.ID
	}
	d.Panels, _ = json.Marshal(in.Panels)
	if err := s.opt.Store.UpdateDashboard(r.Context(), d); err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "dashboard.updated", d.Title, map[string]any{"id": d.ID, "tenant": d.Tenant, "shared": d.Shared})
	s.respondDashboard(w, r, d.ID, http.StatusOK)
}

func (s *Server) deleteDashboard(w http.ResponseWriter, r *http.Request) {
	d, ok := s.loadDashboard(w, r)
	if !ok {
		return
	}
	if !dashboardEditable(currentUser(r), d) {
		apiError(w, http.StatusForbidden, "forbidden", "")
		return
	}
	if err := s.opt.Store.DeleteDashboard(r.Context(), d.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
		s.internalError(w, err)
		return
	}
	s.audit(r, "dashboard.deleted", d.Title, map[string]any{"id": d.ID})
	w.WriteHeader(http.StatusNoContent)
}

// dashboardData evaluates the panels of a dashboard for the requesting user.
func (s *Server) dashboardData(w http.ResponseWriter, r *http.Request) {
	if !s.dataAvailable(w) {
		return
	}
	d, ok := s.loadDashboard(w, r)
	if !ok {
		return
	}
	var panels []customPanel
	if err := json.Unmarshal(d.Panels, &panels); err != nil {
		s.internalError(w, err)
		return
	}
	s.writePanelData(w, r, d.ID, d.Title, d.Tenant, panels)
}

// previewDashboard evaluates unsaved panels for the editor (same restrictions as saved dashboards).
func (s *Server) previewDashboard(w http.ResponseWriter, r *http.Request) {
	if !s.dataAvailable(w) {
		return
	}
	var in dashboardInput
	if !decodeJSON(w, r, &in) {
		return
	}
	if strings.TrimSpace(in.Title) == "" {
		in.Title = "preview"
	}
	if !s.checkDashboardInput(w, r, &in) {
		return
	}
	s.writePanelData(w, r, 0, in.Title, in.Tenant, in.Panels)
}

func (s *Server) writePanelData(w http.ResponseWriter, r *http.Request, id int64, title, tenant string, panels []customPanel) {
	tr := parseRange(r, "24h")
	g := newGrid(tr, time.Now())
	data := s.evalPanels(r.Context(), packagePanels(panels), g, dashboardFilter(currentUser(r), tenant))
	writeJSON(w, http.StatusOK, map[string]any{
		"id": id, "title": title, "range": tr.name, "step": int64(g.step.Seconds()), "times": g.times(), "panels": data,
	})
}

// exportDashboard returns the dashboard as an extension package (YAML), without the guided editor's choices.
func (s *Server) exportDashboard(w http.ResponseWriter, r *http.Request) {
	d, ok := s.loadDashboard(w, r)
	if !ok {
		return
	}
	if !configVisible(currentUser(r), d) {
		// a package without its queries would be no package
		apiError(w, http.StatusForbidden, "forbidden", "")
		return
	}
	var panels []customPanel
	if err := json.Unmarshal(d.Panels, &panels); err != nil {
		s.internalError(w, err)
		return
	}
	if len(panels) == 0 {
		apiError(w, http.StatusUnprocessableEntity, "invalid", "the dashboard has no panels")
		return
	}
	man := dashboardManifest(d.Title, panels)
	out, err := man.YAML()
	if err != nil {
		s.internalError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.yaml"`, man.ID))
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(append([]byte("# Ironwatch extension package: dashboard exported from the web UI\n"), out...))
}

// importDashboard creates private dashboards from the dashboards of an extension package (YAML or JSON). Other
// parts of the package (a device) are not installed: packages with devices are installed under Settings.
func (s *Server) importDashboard(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, extensions.MaxManifestSize+1))
	if err != nil {
		apiError(w, http.StatusBadRequest, "bad_request", "")
		return
	}
	man, err := extensions.Parse(body)
	if err != nil {
		fieldError(w, "manifest", err.Error())
		return
	}
	if len(man.Dashboards) == 0 {
		fieldError(w, "manifest", "the package has no dashboards")
		return
	}
	if len(man.Dashboards) > maxImportDashboards {
		fieldError(w, "manifest", fmt.Sprintf("at most %d dashboards per import", maxImportDashboards))
		return
	}
	u := currentUser(r)
	lang := "en"
	if u.Locale != nil && *u.Locale != "" {
		lang = *u.Locale
	}
	type created struct {
		ID    int64  `json:"id"`
		Title string `json:"title"`
	}
	var todo []store.Dashboard
	for _, db := range man.Dashboards {
		title := strings.TrimSpace(db.Title.Get(lang))
		if title == "" || utf8.RuneCountInString(title) > maxDashboardTitle {
			fieldError(w, "manifest", fmt.Sprintf("dashboard %s: title of 1-%d characters", db.ID, maxDashboardTitle))
			return
		}
		panels := make([]customPanel, len(db.Panels))
		for i, p := range db.Panels {
			panels[i] = customPanel{Panel: p}
		}
		if err := checkPanels(title, panels); err != nil {
			fieldError(w, "manifest", err.Error())
			return
		}
		raw, _ := json.Marshal(panels)
		todo = append(todo, store.Dashboard{OwnerID: &u.ID, Title: title, Panels: raw})
	}
	out := []created{}
	for _, d := range todo {
		id, err := s.opt.Store.CreateDashboard(r.Context(), d)
		if err != nil {
			s.internalError(w, err)
			return
		}
		out = append(out, created{ID: id, Title: d.Title})
	}
	s.audit(r, "dashboard.imported", man.ID, map[string]any{"version": man.Version, "dashboards": len(out)})
	writeJSON(w, http.StatusCreated, map[string]any{"dashboards": out, "deviceIgnored": man.Device != nil})
}
