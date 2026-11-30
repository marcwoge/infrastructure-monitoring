// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"ironwatch/internal/reports"
	"ironwatch/internal/store"
)

// Customer portal: the read-only view of customer staff (role "customer"). It shows the objects of the user's
// tenants with their state, open problems, maintenance windows and (through the report endpoints) availability
// reports. The answer is built field by field from what customers may see: no alert details, acknowledging users,
// notification channels, tickets, check targets, device addresses or maintenance reasons (internal notes).

const maxPublicMessage = 2000

type portalObject struct {
	Kind  string `json:"kind"` // system, device, check
	Name  string `json:"name"`
	Site  string `json:"site,omitempty"`
	Type  string `json:"type,omitempty"` // check type (http, tcp, …)
	State string `json:"state"`
}

// portalAlert is an alert as customers see it. Only outages are named (system or device unreachable, check failing);
// every other alert is a "problem" of the system without rule, subject or value: those may name vulnerabilities,
// certificates, instances, backends with addresses and ports, log lines or URLs.
type portalAlert struct {
	RuleKind  string    `json:"ruleKind"` // host_down, device_down, check_failed or "other"
	Severity  string    `json:"severity"`
	Host      string    `json:"host"`
	Subject   string    `json:"subject"` // the check's name (check_failed only)
	StartedAt time.Time `json:"startedAt"`
}

func newPortalAlert(a store.Alert) portalAlert {
	p := portalAlert{RuleKind: "other", Severity: a.Severity, Host: a.Host, StartedAt: a.StartedAt}
	switch a.RuleKind {
	case ruleHostDown, ruleDeviceDown:
		p.RuleKind = a.RuleKind
	case ruleCheckFailed:
		// the host label of a check is the collector running it: not the customer's business
		p.RuleKind, p.Subject, p.Host = a.RuleKind, a.Subject, ""
	}
	return p
}

type portalIncident struct {
	ID        int64         `json:"id"` // 0 = an alert that belongs to no incident
	Tenant    string        `json:"tenant"`
	StartedAt time.Time     `json:"startedAt"`
	Message   string        `json:"message"`
	MessageAt *time.Time    `json:"messageAt"`
	Alerts    []portalAlert `json:"alerts"`
}

type portalMaintenance struct {
	Tenant   string    `json:"tenant"` // "" = everything
	Site     string    `json:"site"`
	Host     string    `json:"host"`
	StartsAt time.Time `json:"startsAt"`
	EndsAt   time.Time `json:"endsAt"`
	State    string    `json:"state"`
}

func (s *Server) portalOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	sc := requestScope(r)
	now := time.Now()
	objs, err := s.loadObjects(ctx, sc, now)
	if err != nil {
		s.internalError(w, err)
		return
	}
	tenants, err := s.opt.Store.ListTenants(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	visible := []reportTenant{}
	for _, t := range tenants {
		if sc.allows(t.Slug) {
			visible = append(visible, reportTenant{Slug: t.Slug, Name: t.Name})
		}
	}

	objects := []portalObject{}
	add := func(tenant, kind, name, site, typ string) {
		objects = append(objects, portalObject{Kind: kind, Name: name, Site: site, Type: typ,
			State: objs.memberState(tenant, store.StatusMember{Kind: kind, Name: name})})
	}
	for tenant, m := range objs.hosts {
		for _, h := range m {
			add(tenant, reports.KindSystem, h.Host, h.Site, "")
		}
	}
	for tenant, m := range objs.devices {
		for _, d := range m {
			add(tenant, reports.KindDevice, d.Name, d.Site, "")
		}
	}
	for tenant, m := range objs.checks {
		for _, c := range m {
			add(tenant, reports.KindCheck, c.Name, "", c.Type)
		}
	}
	sort.SliceStable(objects, func(i, j int) bool {
		if objects[i].Kind != objects[j].Kind {
			return objects[i].Kind > objects[j].Kind // systems, devices, checks
		}
		return lower(objects[i].Name) < lower(objects[j].Name)
	})

	// open problems: incidents with their firing alerts, and alerts belonging to no incident
	incidents, err := s.opt.Store.OpenIncidents(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	byID := map[int64]*portalIncident{}
	problems := []*portalIncident{}
	for _, inc := range incidents {
		if !sc.allows(inc.Tenant) {
			continue
		}
		p := &portalIncident{ID: inc.ID, Tenant: inc.Tenant, StartedAt: inc.StartedAt, Message: inc.PublicMessage,
			MessageAt: inc.PublicMessageAt, Alerts: []portalAlert{}}
		byID[inc.ID] = p
		problems = append(problems, p)
	}
	for _, a := range objs.alerts {
		pa := newPortalAlert(a)
		if a.IncidentID != nil && byID[*a.IncidentID] != nil {
			byID[*a.IncidentID].Alerts = append(byID[*a.IncidentID].Alerts, pa)
			continue
		}
		problems = append(problems, &portalIncident{Tenant: a.Tenant, StartedAt: a.StartedAt, Alerts: []portalAlert{pa}})
	}
	open := []portalIncident{}
	for _, p := range problems {
		if len(p.Alerts) > 0 {
			open = append(open, *p)
		}
	}
	sort.SliceStable(open, func(i, j int) bool { return open[i].StartedAt.After(open[j].StartedAt) })

	maint := []portalMaintenance{}
	for _, m := range visibleMaintenance(sc, objs.maint) {
		maint = append(maint, portalMaintenance{Tenant: m.Tenant, Site: m.Site, Host: m.Host, StartsAt: m.StartsAt, EndsAt: m.EndsAt,
			State: maintenanceState(m, now)})
	}
	sort.SliceStable(maint, func(i, j int) bool { return maint[i].StartsAt.Before(maint[j].StartsAt) })

	writeJSON(w, http.StatusOK, map[string]any{
		"tenants": visible, "objects": objects, "incidents": open, "maintenance": maint, "checkedAt": now.UTC(),
	})
}

// setIncidentPublicMessage sets the message customers (portal) and status pages show for an incident.
func (s *Server) setIncidentPublicMessage(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req struct {
		Message string `json:"message"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	req.Message = strings.TrimSpace(req.Message)
	if utf8.RuneCountInString(req.Message) > maxPublicMessage {
		fieldError(w, "message", "max 2000 characters")
		return
	}
	inc, err := s.opt.Store.IncidentByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !requestScope(r).allows(inc.Tenant)) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	if err := s.opt.Store.SetIncidentPublicMessage(r.Context(), id, req.Message); err != nil {
		s.internalError(w, err)
		return
	}
	s.statusPages.clear()
	s.audit(r, "incident.public_message", inc.Tenant+"/"+strconv.FormatInt(id, 10), map[string]any{"message": req.Message})
	if inc, err = s.opt.Store.IncidentByID(r.Context(), id); err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, inc)
}
