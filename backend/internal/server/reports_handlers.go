// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"context"
	"errors"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"time"

	"ironwatch/internal/branding"
	"ironwatch/internal/notify"
	"ironwatch/internal/reports"
	"ironwatch/internal/store"
)

const maxReportRecipients = 20

func (s *Server) reportLocation(ctx context.Context) *time.Location {
	if s.opt.Notifier == nil {
		return time.UTC
	}
	return s.opt.Notifier.Settings(ctx).Location()
}

type reportTenant struct {
	Slug string `json:"slug"`
	Name string `json:"name"`
}

// reportRequest resolves tenant and period of a report request. Only tenants the user may see are reported on;
// a tenant outside the user's scope is answered like one that does not exist.
func (s *Server) reportRequest(w http.ResponseWriter, r *http.Request) (targets []reports.Target, visible []reportTenant, from, to time.Time, ok bool) {
	q := r.URL.Query()
	loc := s.reportLocation(r.Context())
	from, to, err := reports.ParsePeriod(q.Get("period"), q.Get("from"), q.Get("to"), time.Now(), loc)
	if p, isPeriod := reports.IsPeriodError(err); isPeriod {
		fieldError(w, p.Field, p.Message)
		return nil, nil, from, to, false
	}
	settings, err := s.opt.Store.ListReportSettings(r.Context())
	if err != nil {
		s.internalError(w, err)
		return nil, nil, from, to, false
	}
	sc := requestScope(r)
	tenant := q.Get("tenant")
	visible = []reportTenant{}
	found := false
	for _, st := range settings {
		if !sc.allows(st.TenantSlug) {
			continue
		}
		visible = append(visible, reportTenant{Slug: st.TenantSlug, Name: st.TenantName})
		if tenant == "" || tenant == st.TenantSlug {
			targets = append(targets, reports.Target{Slug: st.TenantSlug, Name: st.TenantName, SLATarget: st.SLATarget})
			found = true
		}
	}
	if tenant != "" && !found {
		apiError(w, http.StatusNotFound, "not_found", "")
		return nil, nil, from, to, false
	}
	return targets, visible, from, to, true
}

// buildReports computes the reports for the JSON and the PDF answer alike. For customers (portal) the internal details
// are removed before anything is rendered (see reports.Redact).
func (s *Server) buildReports(r *http.Request, targets []reports.Target, from, to, now time.Time, loc *time.Location) ([]reports.Report, error) {
	list, err := reports.Build(r.Context(), s.opt.Store, targets, from, to, now, loc)
	if err == nil && currentUser(r).Role == store.RoleCustomer {
		reports.Redact(list)
	}
	return list, err
}

func (s *Server) availabilityReport(w http.ResponseWriter, r *http.Request) {
	targets, visible, from, to, ok := s.reportRequest(w, r)
	if !ok {
		return
	}
	loc := s.reportLocation(r.Context())
	list, err := s.buildReports(r, targets, from, to, time.Now(), loc)
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"from": from, "to": to, "timezone": loc.String(), "tenants": visible, "reports": list,
	})
}

func (s *Server) availabilityReportPDF(w http.ResponseWriter, r *http.Request) {
	targets, _, from, to, ok := s.reportRequest(w, r)
	if !ok {
		return
	}
	locale := r.URL.Query().Get("lang")
	if !reports.ValidLocale(locale) {
		bs, _ := s.loadBrandingSettings(r.Context())
		if locale = branding.Effective(bs, nil).DefaultLocale; !reports.ValidLocale(locale) {
			locale = "en"
		}
	}
	loc := s.reportLocation(r.Context())
	now := time.Now()
	list, err := s.buildReports(r, targets, from, to, now, loc)
	if err != nil {
		s.internalError(w, err)
		return
	}
	brand, err := reports.LoadBrand(r.Context(), s.opt.Store)
	if err != nil {
		s.internalError(w, err)
		return
	}
	pdf, err := reports.RenderPDF(list, brand, locale, loc, now)
	if err != nil {
		s.internalError(w, err)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/pdf")
	h.Set("Content-Length", strconv.Itoa(len(pdf)))
	h.Set("Content-Disposition", `attachment; filename="`+reports.FileName(r.URL.Query().Get("tenant"), from, to, loc)+`"`)
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(pdf)
}

func (s *Server) listReportSettings(w http.ResponseWriter, r *http.Request) {
	list, err := s.opt.Store.ListReportSettings(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"settings": list, "defaultSlaTarget": store.DefaultSLATarget})
}

func (s *Server) putReportSettings(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req struct {
		SLATarget  float64  `json:"slaTarget"`
		Enabled    bool     `json:"enabled"`
		ChannelID  *int64   `json:"channelId"`
		Recipients []string `json:"recipients"`
		Locale     string   `json:"locale"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.SLATarget <= 0 || req.SLATarget > 100 {
		fieldError(w, "slaTarget", "greater than 0 and at most 100")
		return
	}
	if req.Locale == "" {
		req.Locale = "de"
	}
	if !reports.ValidLocale(req.Locale) {
		fieldError(w, "locale", "de or en")
		return
	}
	recipients := []string{}
	for _, a := range req.Recipients {
		if a = strings.TrimSpace(a); a == "" {
			continue
		}
		if _, err := mail.ParseAddress(a); err != nil {
			fieldError(w, "recipients", "invalid address: "+a)
			return
		}
		recipients = append(recipients, a)
	}
	if len(recipients) > maxReportRecipients {
		fieldError(w, "recipients", "at most 20 addresses")
		return
	}
	if req.ChannelID != nil {
		ch, err := s.opt.Store.Channel(r.Context(), *req.ChannelID)
		if errors.Is(err, store.ErrNotFound) || (err == nil && ch.Type != notify.TypeEmail) {
			fieldError(w, "channelId", "an e-mail channel is required")
			return
		}
		if err != nil {
			s.internalError(w, err)
			return
		}
	} else if req.Enabled {
		fieldError(w, "channelId", "an e-mail channel is required")
		return
	}
	in := store.ReportSettings{TenantID: id, SLATarget: req.SLATarget, Enabled: req.Enabled, ChannelID: req.ChannelID,
		Recipients: recipients, Locale: req.Locale}
	if err := s.opt.Store.SaveReportSettings(r.Context(), in); errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	saved, err := s.opt.Store.ReportSettingsFor(r.Context(), id)
	if err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "report.settings_updated", saved.TenantSlug, map[string]any{
		"slaTarget": saved.SLATarget, "enabled": saved.Enabled, "channelId": saved.ChannelID,
		"recipients": len(saved.Recipients), "locale": saved.Locale,
	})
	writeJSON(w, http.StatusOK, saved)
}

// sendReport mails the report of the previous month now (in addition to the monthly e-mail, which is not affected).
func (s *Server) sendReport(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	settings, err := s.opt.Store.ReportSettingsFor(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	if settings.ChannelID == nil {
		fieldError(w, "channelId", "an e-mail channel is required")
		return
	}
	loc := s.reportLocation(r.Context())
	from, to := reports.PreviousMonth(time.Now(), loc)
	m := &reports.Mailer{St: s.opt.Store, Notifier: s.opt.Notifier, Log: s.log}
	n, err := m.Send(r.Context(), settings, from, to)
	details := map[string]any{"period": from.In(loc).Format("2006-01"), "recipients": n, "locale": settings.Locale}
	if err != nil {
		details["error"] = err.Error()
		s.audit(r, "report.send_failed", settings.TenantSlug, details)
		apiError(w, http.StatusBadGateway, "report_send_failed", err.Error())
		return
	}
	s.audit(r, "report.sent_manually", settings.TenantSlug, details)
	writeJSON(w, http.StatusOK, map[string]any{"period": details["period"], "recipients": n})
}
