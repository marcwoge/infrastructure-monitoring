// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"bytes"
	"container/list"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"ironwatch/internal/branding"
	"ironwatch/internal/reports"
	"ironwatch/internal/store"
)

// Public status pages (see migration 0040). Administrators pick the components of a page and their public names;
// the page is served without login under its slug and shows only those names and their states: never host names,
// addresses, check targets, alert texts or metric values.

const (
	statusPageMaxComponents = 50
	statusPageMaxMembers    = 50
	statusPageMaxHistory    = 90
	statusPageCacheTTL      = 30 * time.Second
	// statusPageMaintenanceAhead: planned maintenance is announced this far ahead
	statusPageMaintenanceAhead = 30 * 24 * time.Hour
	// publicRateLimit requests per client address and minute to the public status endpoints
	publicRateLimit = 120
)

var (
	readableSlug = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,63}$`)
	randomSlug   = regexp.MustCompile(`^[A-Za-z0-9_-]{22,64}$`)
	// reservedSlugs are the directories of the web UI's files: the gateway maps /status/<dir>/… to them
	reservedSlugs = map[string]bool{"assets": true, "branding": true}
)

// newStatusSlug returns an unguessable slug (128 random bits).
func newStatusSlug() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// ---------- public view ----------

type publicDay struct {
	Date         string   `json:"date"`
	Availability *float64 `json:"availability"` // nil = nothing measured that day
}

type publicComponent struct {
	Name   string      `json:"name"`
	State  string      `json:"state"`
	Uptime *float64    `json:"uptime"` // over the history period
	Days   []publicDay `json:"days"`
}

type publicIncident struct {
	StartedAt  time.Time  `json:"startedAt"`
	Components []string   `json:"components"`
	Message    string     `json:"message"` // "" = the page shows a standard text
	MessageAt  *time.Time `json:"messageAt"`
}

type publicMaintenance struct {
	StartsAt   time.Time `json:"startsAt"`
	EndsAt     time.Time `json:"endsAt"`
	State      string    `json:"state"` // active | planned
	Components []string  `json:"components"`
}

// publicStatus is everything a status page shows. It is built only from the page's configuration (public names)
// and states: nothing else of the tenant ends up in it.
type publicStatus struct {
	Title       string              `json:"title"`
	Description string              `json:"description"`
	HasLogo     bool                `json:"hasLogo"`
	LogoVersion int64               `json:"logoVersion,omitempty"`
	State       string              `json:"state"`
	UpdatedAt   time.Time           `json:"updatedAt"`
	HistoryDays int                 `json:"historyDays"`
	Components  []publicComponent   `json:"components"`
	Incidents   []publicIncident    `json:"incidents"`
	Maintenance []publicMaintenance `json:"maintenance"`
}

func round3(v *float64) *float64 {
	if v == nil {
		return nil
	}
	r := math.Round(*v*1000) / 1000
	return &r
}

// statusPageView computes what the page shows now.
func (s *Server) statusPageView(ctx context.Context, p store.StatusPage) (publicStatus, error) {
	now := time.Now()
	tenant := p.TenantSlug
	sc := scope{tenants: map[string]bool{tenant: true}}
	objs, err := s.loadObjects(ctx, sc, now)
	if err != nil {
		return publicStatus{}, err
	}
	out := publicStatus{Title: p.Title, Description: p.Description, HasLogo: p.HasLogo, UpdatedAt: now.UTC(),
		HistoryDays: p.HistoryDays, Components: []publicComponent{}, Incidents: []publicIncident{}, Maintenance: []publicMaintenance{}}
	if p.HasLogo {
		out.LogoVersion = p.UpdatedAt.Unix()
	}

	// availability per object and day
	byObject := map[string]reports.Object{}
	if p.HistoryDays > 0 {
		loc := s.reportLocation(ctx)
		y, m, d := now.In(loc).Date()
		to := time.Date(y, m, d+1, 0, 0, 0, 0, loc)
		from := time.Date(y, m, d+1-p.HistoryDays, 0, 0, 0, 0, loc)
		list, err := reports.BuildObjectDays(ctx, s.opt.Store, []reports.Target{{Slug: tenant, Name: tenant, SLATarget: 0}}, from, to, now, loc)
		if err != nil {
			return publicStatus{}, err
		}
		for _, r := range list {
			for _, l := range [][]reports.Object{r.Systems, r.Devices, r.Checks} {
				for _, o := range l {
					byObject[o.Kind+"|"+lower(o.Name)] = o
				}
			}
		}
	}

	states := make([]string, 0, len(p.Components))
	for _, c := range p.Components {
		ms := make([]string, 0, len(c.Members))
		var days []publicDay
		var base, down int64
		for _, m := range c.Members {
			ms = append(ms, objs.memberState(tenant, m))
			o, ok := byObject[m.Kind+"|"+lower(m.Name)]
			if !ok {
				continue
			}
			if o.Availability != nil {
				base += o.MeasuredSec - o.MaintenanceSec
				down += o.DowntimeSec
			}
			// a group is as available as its least available member that day
			if days == nil {
				days = make([]publicDay, len(o.Days))
				for i, d := range o.Days {
					days[i] = publicDay{Date: d.Date}
				}
			}
			for i, d := range o.Days {
				if i < len(days) && d.Availability != nil && (days[i].Availability == nil || *d.Availability < *days[i].Availability) {
					days[i].Availability = d.Availability
				}
			}
		}
		pc := publicComponent{Name: c.Name, State: componentState(ms), Days: []publicDay{}}
		for _, d := range days {
			pc.Days = append(pc.Days, publicDay{Date: d.Date, Availability: round3(d.Availability)})
		}
		if base > 0 {
			v := 100 * float64(base-down) / float64(base)
			pc.Uptime = round3(&v)
		}
		states = append(states, pc.State)
		out.Components = append(out.Components, pc)
	}
	out.State = worstState(states)

	// open incidents touching a component of the page
	incidents, err := s.opt.Store.OpenIncidents(ctx)
	if err != nil {
		return publicStatus{}, err
	}
	for _, inc := range incidents {
		if inc.Tenant != tenant {
			continue
		}
		var names []string
		for _, c := range p.Components {
			if componentHit(c, func(m store.StatusMember) bool {
				for _, a := range objs.alerts {
					if a.IncidentID != nil && *a.IncidentID == inc.ID {
						if hit, _ := alertAffects(a, tenant, m); hit {
							return true
						}
					}
				}
				return false
			}) {
				names = append(names, c.Name)
			}
		}
		if len(names) > 0 {
			out.Incidents = append(out.Incidents, publicIncident{StartedAt: inc.StartedAt.UTC(), Components: names,
				Message: inc.PublicMessage, MessageAt: inc.PublicMessageAt})
		}
	}

	// current and planned maintenance of the components (without the internal reason)
	for _, w := range objs.maint {
		if !w.EndsAt.After(now) || w.StartsAt.After(now.Add(statusPageMaintenanceAhead)) {
			continue
		}
		var names []string
		for _, c := range p.Components {
			if componentHit(c, func(m store.StatusMember) bool {
				site, ok := objs.exists(tenant, m)
				return ok && windowCovers(w, tenant, site, m)
			}) {
				names = append(names, c.Name)
			}
		}
		if len(names) > 0 {
			state := "planned"
			if w.Active(now) {
				state = "active"
			}
			out.Maintenance = append(out.Maintenance, publicMaintenance{StartsAt: w.StartsAt.UTC(), EndsAt: w.EndsAt.UTC(), State: state, Components: names})
		}
	}
	sort.SliceStable(out.Maintenance, func(i, j int) bool { return out.Maintenance[i].StartsAt.Before(out.Maintenance[j].StartsAt) })
	return out, nil
}

func componentHit(c store.StatusComponent, fn func(store.StatusMember) bool) bool {
	for _, m := range c.Members {
		if fn(m) {
			return true
		}
	}
	return false
}

// ---------- public endpoints ----------

type cachedStatus struct {
	body    []byte
	expires time.Time
}

// statusCache keeps the rendered pages for a short time: the public endpoint is cheap even under load. Every change
// of a page clears it and starts a new generation; a page computed before the change (e.g. while the page was being
// disabled) is not stored afterwards.
type statusCache struct {
	mu    sync.Mutex
	pages map[string]cachedStatus
	gen   uint64
}

// generation is read before a page is loaded and passed to put.
func (c *statusCache) generation() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.gen
}

func (c *statusCache) get(slug string, now time.Time) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.pages[slug]
	if !ok || now.After(e.expires) {
		return nil, false
	}
	return e.body, true
}

func (c *statusCache) put(slug string, body []byte, now time.Time, gen uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if gen != c.gen {
		return // the pages changed meanwhile: this answer may be outdated
	}
	if c.pages == nil {
		c.pages = map[string]cachedStatus{}
	}
	// only enabled pages are cached, so the map stays as small as the number of pages
	for k, e := range c.pages {
		if now.After(e.expires) {
			delete(c.pages, k)
		}
	}
	c.pages[slug] = cachedStatus{body: body, expires: now.Add(statusPageCacheTTL)}
}

func (c *statusCache) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pages = nil
	c.gen++
}

// rateLimiter counts requests per key in fixed windows. It keeps at most maxKeys keys and forgets the least recently
// seen one first, so memory and time per request stay constant under a flood of addresses.
type rateLimiter struct {
	mu      sync.Mutex
	max     int
	window  time.Duration
	maxKeys int
	hits    map[string]*list.Element // values are *rateWindow
	order   *list.List               // most recently seen first
	now     func() time.Time
}

type rateWindow struct {
	key   string
	start time.Time
	n     int
}

const rateLimiterKeys = 10000

func newRateLimiter(max int, window time.Duration) *rateLimiter {
	return &rateLimiter{max: max, window: window, maxKeys: rateLimiterKeys, hits: map[string]*list.Element{}, order: list.New(), now: time.Now}
}

func (l *rateLimiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if e, ok := l.hits[key]; ok {
		l.order.MoveToFront(e)
		w := e.Value.(*rateWindow)
		if now.Sub(w.start) >= l.window {
			w.start, w.n = now, 0
		}
		w.n++
		return w.n <= l.max
	}
	if l.order.Len() >= l.maxKeys {
		oldest := l.order.Back()
		delete(l.hits, oldest.Value.(*rateWindow).key)
		l.order.Remove(oldest)
	}
	l.hits[key] = l.order.PushFront(&rateWindow{key: key, start: now, n: 1})
	return l.max >= 1
}

// rateKey is the client an address counts for: IPv4 addresses one by one, IPv6 by /64 (one network gets many).
func rateKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a = a.Unmap()
	if a.Is4() {
		return a.String()
	}
	p, err := a.Prefix(64)
	if err != nil {
		return a.String()
	}
	return p.String()
}

// publicLimited answers 429 when the client exceeded the limit of the public endpoints.
func (s *Server) publicLimited(w http.ResponseWriter, r *http.Request) bool {
	if s.publicLimit.allow(rateKey(clientIP(r))) {
		return false
	}
	w.Header().Set("Retry-After", "60")
	apiError(w, http.StatusTooManyRequests, "rate_limited", "")
	return true
}

func publicHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "public, max-age="+strconv.Itoa(int(statusPageCacheTTL.Seconds())))
	h.Set("X-Content-Type-Options", "nosniff")
	// the slug is the only secret of a page with a random one: keep it out of search engines
	h.Set("X-Robots-Tag", "noindex")
}

func (s *Server) publicStatusPage(w http.ResponseWriter, r *http.Request) {
	if s.publicLimited(w, r) {
		return
	}
	slug := r.PathValue("slug")
	now := time.Now()
	gen := s.statusPages.generation()
	if body, ok := s.statusPages.get(slug, now); ok {
		writePublicJSON(w, body)
		return
	}
	if !readableSlug.MatchString(slug) && !randomSlug.MatchString(slug) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	p, err := s.opt.Store.EnabledStatusPage(r.Context(), slug)
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	view, err := s.statusPageView(r.Context(), p)
	if err != nil {
		s.internalError(w, err)
		return
	}
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(view); err != nil {
		s.internalError(w, err)
		return
	}
	s.statusPages.put(slug, buf.Bytes(), now, gen)
	writePublicJSON(w, buf.Bytes())
}

func writePublicJSON(w http.ResponseWriter, body []byte) {
	publicHeaders(w)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func (s *Server) publicStatusLogo(w http.ResponseWriter, r *http.Request) {
	if s.publicLimited(w, r) {
		return
	}
	slug := r.PathValue("slug")
	if !readableSlug.MatchString(slug) && !randomSlug.MatchString(slug) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	data, ct, err := s.opt.Store.StatusPageLogo(r.Context(), slug)
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	publicHeaders(w)
	h := w.Header()
	h.Set("Content-Type", ct)
	h.Set("Content-Length", strconv.Itoa(len(data)))
	// uploaded SVGs may contain scripts; they must never run when opened directly
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
	_, _ = w.Write(data)
}

// ---------- administration ----------

func (s *Server) listStatusPages(w http.ResponseWriter, r *http.Request) {
	list, err := s.opt.Store.ListStatusPages(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"pages": list})
}

type statusObjectRef struct {
	Name string `json:"name"`
	Site string `json:"site,omitempty"`
}

// statusPageObjects lists the objects of a tenant that can be put on a status page.
func (s *Server) statusPageObjects(w http.ResponseWriter, r *http.Request) {
	tenant := r.URL.Query().Get("tenant")
	objs, err := s.loadObjects(r.Context(), scope{tenants: map[string]bool{tenant: true}}, time.Now())
	if err != nil {
		s.internalError(w, err)
		return
	}
	systems, devices, checks := []statusObjectRef{}, []statusObjectRef{}, []statusObjectRef{}
	for _, h := range objs.hosts[tenant] {
		systems = append(systems, statusObjectRef{Name: h.Host, Site: h.Site})
	}
	for _, d := range objs.devices[tenant] {
		devices = append(devices, statusObjectRef{Name: d.Name, Site: d.Site})
	}
	for _, c := range objs.checks[tenant] {
		checks = append(checks, statusObjectRef{Name: c.Name})
	}
	for _, l := range [][]statusObjectRef{systems, devices, checks} {
		sort.Slice(l, func(i, j int) bool { return lower(l[i].Name) < lower(l[j].Name) })
	}
	writeJSON(w, http.StatusOK, map[string]any{"systems": systems, "devices": devices, "checks": checks})
}

type statusPageRequest struct {
	Tenant      string                  `json:"tenant"`
	Slug        string                  `json:"slug"`
	Enabled     bool                    `json:"enabled"`
	Title       string                  `json:"title"`
	Description string                  `json:"description"`
	Components  []store.StatusComponent `json:"components"`
	HistoryDays *int                    `json:"historyDays"`
}

// validStatusPage checks a request and turns it into a page (without ID).
func (s *Server) validStatusPage(w http.ResponseWriter, r *http.Request, req statusPageRequest) (store.StatusPage, bool) {
	p := store.StatusPage{Enabled: req.Enabled, Title: strings.TrimSpace(req.Title), Description: strings.TrimSpace(req.Description),
		Slug: strings.TrimSpace(req.Slug), HistoryDays: statusPageMaxHistory, Components: []store.StatusComponent{}}
	tenants, err := s.opt.Store.ListTenants(r.Context())
	if err != nil {
		s.internalError(w, err)
		return p, false
	}
	for _, t := range tenants {
		if t.Slug == req.Tenant {
			p.TenantID, p.TenantSlug = t.ID, t.Slug
		}
	}
	switch {
	case p.TenantID == 0:
		fieldError(w, "tenant", "unknown tenant")
		return p, false
	case p.Title == "" || utf8.RuneCountInString(p.Title) > 100:
		fieldError(w, "title", "1-100 characters")
		return p, false
	case utf8.RuneCountInString(p.Description) > 2000:
		fieldError(w, "description", "max 2000 characters")
		return p, false
	case p.Slug != "" && ((!readableSlug.MatchString(p.Slug) && !randomSlug.MatchString(p.Slug)) || reservedSlugs[p.Slug]):
		fieldError(w, "slug", "3-64 characters: a-z, 0-9 and -")
		return p, false
	case req.HistoryDays != nil && (*req.HistoryDays < 0 || *req.HistoryDays > statusPageMaxHistory):
		fieldError(w, "historyDays", "0-90")
		return p, false
	case len(req.Components) > statusPageMaxComponents:
		fieldError(w, "components", "at most 50 components")
		return p, false
	}
	if req.HistoryDays != nil {
		p.HistoryDays = *req.HistoryDays
	}
	if p.Slug == "" {
		if p.Slug, err = newStatusSlug(); err != nil {
			s.internalError(w, err)
			return p, false
		}
	}
	objs, err := s.loadObjects(r.Context(), scope{tenants: map[string]bool{p.TenantSlug: true}}, time.Now())
	if err != nil {
		s.internalError(w, err)
		return p, false
	}
	names := map[string]bool{}
	for _, c := range req.Components {
		c.Name = strings.TrimSpace(c.Name)
		if c.Name == "" || utf8.RuneCountInString(c.Name) > 100 {
			fieldError(w, "components", "every component needs a public name (max 100 characters)")
			return p, false
		}
		if names[lower(c.Name)] {
			fieldError(w, "components", "duplicate component: "+c.Name)
			return p, false
		}
		names[lower(c.Name)] = true
		if len(c.Members) == 0 || len(c.Members) > statusPageMaxMembers {
			fieldError(w, "components", c.Name+": 1-50 monitored objects")
			return p, false
		}
		members := make([]store.StatusMember, 0, len(c.Members))
		for _, m := range c.Members {
			m.Name = strings.TrimSpace(m.Name)
			if _, ok := objs.exists(p.TenantSlug, m); !ok {
				fieldError(w, "components", c.Name+": unknown "+m.Kind+" "+m.Name)
				return p, false
			}
			members = append(members, m)
		}
		p.Components = append(p.Components, store.StatusComponent{Name: c.Name, Members: members})
	}
	return p, true
}

func (s *Server) createStatusPage(w http.ResponseWriter, r *http.Request) {
	var req statusPageRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	p, ok := s.validStatusPage(w, r, req)
	if !ok {
		return
	}
	id, err := s.opt.Store.SaveStatusPage(r.Context(), p)
	if errors.Is(err, store.ErrConflict) {
		fieldError(w, "slug", "already taken")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	s.statusPages.clear()
	s.audit(r, "status_page.created", p.TenantSlug+"/"+p.Title, map[string]any{"enabled": p.Enabled, "components": len(p.Components)})
	s.writeStatusPage(w, r, id, http.StatusCreated)
}

func (s *Server) updateStatusPage(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req statusPageRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	old, err := s.opt.Store.StatusPageByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	if strings.TrimSpace(req.Slug) == "" {
		req.Slug = old.Slug // a new random slug only on request (see rotate)
	}
	p, ok := s.validStatusPage(w, r, req)
	if !ok {
		return
	}
	p.ID = id
	if _, err := s.opt.Store.SaveStatusPage(r.Context(), p); errors.Is(err, store.ErrConflict) {
		fieldError(w, "slug", "already taken")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	s.statusPages.clear()
	s.audit(r, "status_page.updated", p.TenantSlug+"/"+p.Title, map[string]any{"enabled": p.Enabled, "components": len(p.Components),
		"slugChanged": p.Slug != old.Slug})
	s.writeStatusPage(w, r, id, http.StatusOK)
}

// rotateStatusPageSlug gives the page a new random slug: the old address stops working at once.
func (s *Server) rotateStatusPageSlug(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	p, err := s.opt.Store.StatusPageByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	if p.Slug, err = newStatusSlug(); err != nil {
		s.internalError(w, err)
		return
	}
	if _, err := s.opt.Store.SaveStatusPage(r.Context(), p); err != nil {
		s.internalError(w, err)
		return
	}
	s.statusPages.clear()
	s.audit(r, "status_page.slug_rotated", p.TenantSlug+"/"+p.Title, nil)
	s.writeStatusPage(w, r, id, http.StatusOK)
}

func (s *Server) writeStatusPage(w http.ResponseWriter, r *http.Request, id int64, status int) {
	p, err := s.opt.Store.StatusPageByID(r.Context(), id)
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, status, p)
}

func (s *Server) deleteStatusPage(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	p, err := s.opt.Store.StatusPageByID(r.Context(), id)
	if err == nil {
		err = s.opt.Store.DeleteStatusPage(r.Context(), id)
	}
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	s.statusPages.clear()
	s.audit(r, "status_page.deleted", p.TenantSlug+"/"+p.Title, nil)
	w.WriteHeader(http.StatusNoContent)
}

// previewStatusPage shows the page as the public will see it, also while it is disabled.
func (s *Server) previewStatusPage(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	p, err := s.opt.Store.StatusPageByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	view, err := s.statusPageView(r.Context(), p)
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) putStatusPageLogo(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, branding.MaxAssetSize+1))
	if err != nil {
		apiError(w, http.StatusBadRequest, "bad_request", "")
		return
	}
	ct, err := branding.DetectImage(branding.AssetLogo, data)
	if err != nil {
		fieldError(w, "logo", err.Error())
		return
	}
	s.setStatusPageLogo(w, r, id, data, ct)
}

func (s *Server) deleteStatusPageLogo(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	s.setStatusPageLogo(w, r, id, nil, "")
}

func (s *Server) setStatusPageLogo(w http.ResponseWriter, r *http.Request, id int64, data []byte, ct string) {
	err := s.opt.Store.SetStatusPageLogo(r.Context(), id, data, ct)
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	s.statusPages.clear()
	s.audit(r, "status_page.logo_changed", strconv.FormatInt(id, 10), map[string]any{"contentType": ct, "bytes": len(data)})
	s.writeStatusPage(w, r, id, http.StatusOK)
}
