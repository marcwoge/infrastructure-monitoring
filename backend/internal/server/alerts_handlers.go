// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"ironwatch/internal/alerting"
	"ironwatch/internal/config"
	"ironwatch/internal/notify"
	"ironwatch/internal/secrets"
	"ironwatch/internal/store"
	"ironwatch/internal/upstream"
)

// ---------- hosts ----------

type hostView struct {
	store.HostRecord
	Online      bool `json:"online"`
	Maintenance bool `json:"maintenance"`
}

func (s *Server) hosts(w http.ResponseWriter, r *http.Request) {
	hosts, err := s.opt.Store.ListHosts(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	hosts = filterHosts(requestScope(r), hosts)
	now := time.Now()
	maint := s.activeMaintenance(r, now)
	out := make([]hostView, 0, len(hosts))
	for _, h := range hosts {
		out = append(out, hostView{HostRecord: h, Online: now.Sub(h.LastSeen) <= upstream.OnlineThreshold,
			Maintenance: store.InMaintenance(maint, h.Tenant, h.Site, h.Host, now)})
	}
	writeJSON(w, http.StatusOK, map[string]any{"hosts": out})
}

func (s *Server) deleteHost(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	h, err := s.opt.Store.DeleteHost(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "host.deleted", h.Tenant+"/"+h.Host, nil)
	w.WriteHeader(http.StatusNoContent)
}

// ---------- alerts ----------

func (s *Server) listAlerts(w http.ResponseWriter, r *http.Request) {
	open, err := s.opt.Store.OpenAlerts(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	resolved, err := s.opt.Store.ResolvedAlerts(r.Context(), 100)
	if err != nil {
		s.internalError(w, err)
		return
	}
	sc := requestScope(r)
	now := time.Now()
	maint := s.activeMaintenance(r, now)
	// which channel was notified when (escalation); channels are admin-only, so others do not see their names
	var sent map[int64][]store.AlertNotification
	if currentUser(r).Role == store.RoleAdmin {
		ids := make([]int64, 0, len(open)+len(resolved))
		for _, a := range append(append([]store.Alert{}, open...), resolved...) {
			ids = append(ids, a.ID)
		}
		if sent, err = s.opt.Store.AlertNotifications(r.Context(), ids); err != nil {
			s.internalError(w, err)
			return
		}
	}
	// helpdesk tickets of the incidents (the channel name only for admins, like the notifications)
	var incidentIDs []int64
	for _, a := range append(append([]store.Alert{}, open...), resolved...) {
		if a.IncidentID != nil && !slices.Contains(incidentIDs, *a.IncidentID) {
			incidentIDs = append(incidentIDs, *a.IncidentID)
		}
	}
	tickets := map[int64][]store.IncidentTicket{}
	if len(incidentIDs) > 0 {
		list, err := s.opt.Store.IncidentTickets(r.Context(), incidentIDs)
		if err != nil {
			s.internalError(w, err)
			return
		}
		for _, t := range list {
			if t.TicketNumber == "" {
				continue // not opened (yet)
			}
			if currentUser(r).Role != store.RoleAdmin {
				t.Channel = ""
			}
			tickets[t.IncidentID] = append(tickets[t.IncidentID], t)
		}
	}
	// messages for customers and status pages of the open incidents
	messages := map[int64]string{}
	if len(incidentIDs) > 0 {
		open, err := s.opt.Store.OpenIncidents(r.Context())
		if err != nil {
			s.internalError(w, err)
			return
		}
		for _, inc := range open {
			messages[inc.ID] = inc.PublicMessage
		}
	}
	view := func(list []store.Alert) []alertView {
		out := make([]alertView, 0, len(list))
		for _, a := range filterAlerts(sc, list) {
			v := alertView{Alert: a, Notifications: sent[a.ID]}
			if a.IncidentID != nil {
				v.Tickets = tickets[*a.IncidentID]
				v.PublicMessage = messages[*a.IncidentID]
			}
			if a.Status == "resolved" {
				// fired but never notified: silenced by a maintenance window
				v.Maintenance = a.FiringAt != nil && a.LastNotifiedAt == nil
			} else {
				v.Maintenance = store.InMaintenance(maint, a.Tenant, a.Site, a.Host, now)
			}
			out = append(out, v)
		}
		return out
	}
	writeJSON(w, http.StatusOK, map[string]any{"open": view(open), "resolved": view(resolved)})
}

// alertView marks alerts that are (or were) silenced by maintenance.
type alertView struct {
	store.Alert
	Maintenance   bool                      `json:"maintenance"`
	Notifications []store.AlertNotification `json:"notifications,omitempty"`
	// Tickets opened in helpdesks for the incident of the alert.
	Tickets []store.IncidentTicket `json:"tickets,omitempty"`
	// PublicMessage of the incident, shown to customers and on status pages.
	PublicMessage string `json:"publicMessage,omitempty"`
}

func (s *Server) ackAlert(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if a, err := s.opt.Store.AlertByID(r.Context(), id); err != nil || !requestScope(r).allows(a.Tenant) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	if err := s.opt.Store.AckAlert(r.Context(), id, currentUser(r).ID); errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusConflict, "not_ackable", "")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	a, err := s.opt.Store.AlertByID(r.Context(), id)
	if err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "alert.acknowledged", a.RuleKind+" "+a.Host+" "+a.Subject, nil)
	writeJSON(w, http.StatusOK, a)
}

// ackIncident acknowledges every firing, unacknowledged alert of an incident (in the caller's scope).
func (s *Server) ackIncident(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	members, err := s.opt.Store.IncidentAlerts(r.Context(), []int64{id})
	if err != nil {
		s.internalError(w, err)
		return
	}
	list := members[id]
	if len(list) == 0 {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	for _, a := range list {
		if !requestScope(r).allows(a.Tenant) {
			apiError(w, http.StatusNotFound, "not_found", "")
			return
		}
	}
	n, err := s.opt.Store.AckIncident(r.Context(), id, currentUser(r).ID)
	if err != nil {
		s.internalError(w, err)
		return
	}
	if n == 0 {
		apiError(w, http.StatusConflict, "not_ackable", "")
		return
	}
	a := list[0]
	s.audit(r, "incident.acknowledged", a.Tenant+" "+a.Site+" "+a.Host, map[string]any{"alerts": n})
	writeJSON(w, http.StatusOK, map[string]int64{"acknowledged": n})
}

// ---------- rules ----------

type ruleView struct {
	store.Rule
	Unit string `json:"unit"`
}

func (s *Server) listRules(w http.ResponseWriter, r *http.Request) {
	rules, err := s.opt.Store.ListRules(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	out := make([]ruleView, 0, len(rules))
	for _, rule := range rules {
		out = append(out, ruleView{Rule: rule, Unit: alerting.Unit(rule.Kind)})
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": out})
}

func (s *Server) updateRule(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled    bool    `json:"enabled"`
		Severity   string  `json:"severity"`
		Threshold  float64 `json:"threshold"`
		ForSeconds int     `json:"forSeconds"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	kind := r.PathValue("kind")
	if !notify.Severity(req.Severity).Valid() {
		fieldError(w, "severity", "invalid")
		return
	}
	switch alerting.Unit(kind) {
	case "%":
		if req.Threshold <= 0 || req.Threshold >= 100 {
			fieldError(w, "threshold", "1-99")
			return
		}
	case "min":
		// agents push every 30 s; below 2 minutes a single delayed push would raise an alert
		if req.Threshold < 2 || req.Threshold > 1440 {
			fieldError(w, "threshold", "2-1440")
			return
		}
	case alerting.UnitFactor:
		// baseline rules: below 1.2 times the usual value ordinary fluctuations would raise alerts
		if req.Threshold < 1.2 || req.Threshold > 20 {
			fieldError(w, "threshold", "1.2-20")
			return
		}
	case "d":
		if req.Threshold < 1 || req.Threshold > 365 {
			fieldError(w, "threshold", "1-365")
			return
		}
	case alerting.UnitCount:
		// failures in a row: 0 alerts on the first one
		if req.Threshold < 0 || req.Threshold > 100 || req.Threshold != float64(int(req.Threshold)) {
			fieldError(w, "threshold", "0-100")
			return
		}
	case "level":
		// Wazuh rule levels 0–16; below 7 nearly every login would raise an alert
		if req.Threshold < 7 || req.Threshold > 16 || req.Threshold != float64(int(req.Threshold)) {
			fieldError(w, "threshold", "7-16")
			return
		}
	}
	if req.ForSeconds < 0 || req.ForSeconds > 86400 {
		fieldError(w, "forSeconds", "0-86400")
		return
	}
	rule := store.Rule{Kind: kind, Enabled: req.Enabled, Severity: req.Severity, Threshold: req.Threshold, ForSeconds: req.ForSeconds}
	if err := s.opt.Store.UpdateRule(r.Context(), rule); errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "rule.updated", kind, map[string]any{"enabled": req.Enabled, "severity": req.Severity, "threshold": req.Threshold, "forSeconds": req.ForSeconds})
	writeJSON(w, http.StatusOK, ruleView{Rule: rule, Unit: alerting.Unit(kind)})
}

// ---------- notification channels ----------

type channelRequest struct {
	Name         string          `json:"name"`
	Type         string          `json:"type"`
	Config       json.RawMessage `json:"config"`
	Secret       json.RawMessage `json:"secret"`
	Enabled      bool            `json:"enabled"`
	MinSeverity  string          `json:"minSeverity"`
	TenantID     *int64          `json:"tenantId"`
	Locale       string          `json:"locale"`
	SendResolved bool            `json:"sendResolved"`
	// EscalateAfterMinutes delays the channel: only alerts unacknowledged for that long (0 = immediately).
	EscalateAfterMinutes int             `json:"escalateAfterMinutes"`
	Schedule             *store.Schedule `json:"schedule"`
	// Digest adds the channel to the daily summary of open alerts.
	Digest bool `json:"digest"`
}

func (s *Server) listChannels(w http.ResponseWriter, r *http.Request) {
	chs, err := s.opt.Store.ListChannels(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	for i := range chs {
		chs[i] = maskChannel(chs[i])
	}
	writeJSON(w, http.StatusOK, map[string]any{"channels": chs})
}

// maskChannel never shows a webhook URL still stored in the config (before the startup
// migration of 0.1.21 ran): only scheme and host.
func maskChannel(c store.Channel) store.Channel {
	if c.Type != notify.TypeWebhook {
		return c
	}
	var cfg notify.WebhookConfig
	_ = json.Unmarshal(c.Config, &cfg)
	if cfg.URL != "" {
		cfg.URLHint, cfg.URL = notify.MaskURL(cfg.URL), ""
		c.Config, _ = json.Marshal(cfg)
	}
	return c
}

// openSecret decrypts the sealed secret of a table row (nil if there is none).
func (s *Server) openSecret(table string, id int64, sealed []byte) (json.RawMessage, error) {
	if len(sealed) == 0 {
		return nil, nil
	}
	var raw json.RawMessage
	if err := s.opt.Vault.OpenRow(table, id, sealed, &raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// sealFor returns the function that seals value for its row once the ID is known;
// nil (keep the stored secret) if there is nothing to seal.
func (s *Server) sealFor(table string, value json.RawMessage) store.SealFunc {
	if value == nil {
		return nil
	}
	return func(id int64) ([]byte, error) { return s.opt.Vault.SealRow(table, id, value) }
}

// secretRequired answers an update that keeps a stored secret although the destination
// changed (host, URL, server, …): the secret has to be entered again, so a stolen admin
// session cannot redirect it to a server of its own.
func secretRequired(w http.ResponseWriter, field string) {
	writeJSON(w, http.StatusBadRequest, map[string]string{"error": "secret_required", "field": field,
		"message": "the destination changed: enter the stored password or secret again"})
}

// mergeSecret overlays non-empty fields of the new secret on the stored (decrypted) one,
// so the UI never needs to know (or resend) stored secrets.
func mergeSecret(stored, incoming json.RawMessage) (json.RawMessage, error) {
	merged := map[string]any{}
	if len(stored) > 0 && string(stored) != "null" {
		if err := json.Unmarshal(stored, &merged); err != nil {
			return nil, err
		}
	}
	if len(incoming) > 0 && string(incoming) != "null" {
		var in map[string]any
		if err := json.Unmarshal(incoming, &in); err != nil {
			return nil, &notify.FieldError{Field: "secret", Message: "invalid"}
		}
		for k, v := range in {
			if str, ok := v.(string); ok && str == "" {
				continue
			}
			merged[k] = v
		}
	}
	if len(merged) == 0 {
		return nil, nil
	}
	return json.Marshal(merged)
}

// webhookURLToSecret moves the URL of a webhook channel into the secret: Slack, Teams and
// Discord put the token into the path. A URL in the request config (API clients of older
// versions) counts as a new secret URL; a URL still in the stored config (not yet migrated)
// as the stored one.
func webhookURLToSecret(config, incoming, oldConfig, stored json.RawMessage) (json.RawMessage, json.RawMessage, json.RawMessage) {
	obj := func(raw json.RawMessage) map[string]any {
		m := map[string]any{}
		if len(raw) > 0 {
			_ = json.Unmarshal(raw, &m)
		}
		return m
	}
	str := func(m map[string]any, k string) string { v, _ := m[k].(string); return strings.TrimSpace(v) }
	cfg, in := obj(config), obj(incoming)
	if u := str(cfg, "url"); u != "" && str(in, "url") == "" {
		in["url"] = u
	}
	delete(cfg, "url")
	delete(cfg, "urlHint")
	if old := str(obj(oldConfig), "url"); old != "" {
		st := obj(stored)
		if str(st, "url") == "" {
			st["url"] = old
			stored, _ = json.Marshal(st)
		}
	}
	config, _ = json.Marshal(cfg)
	incoming, _ = json.Marshal(in)
	return config, incoming, stored
}

// validateChannel checks the request and returns the merged (decrypted) secret; existing is
// the stored channel on update.
func (s *Server) validateChannel(w http.ResponseWriter, req *channelRequest, existing *store.Channel) (json.RawMessage, bool) {
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || utf8.RuneCountInString(req.Name) > 100 {
		fieldError(w, "name", "1-100 characters")
		return nil, false
	}
	if !notify.Severity(req.MinSeverity).Valid() {
		fieldError(w, "minSeverity", "invalid")
		return nil, false
	}
	if !config.IsSupportedLocale(req.Locale) {
		fieldError(w, "locale", "unsupported language")
		return nil, false
	}
	if req.EscalateAfterMinutes < 0 || req.EscalateAfterMinutes > 10080 {
		fieldError(w, "escalateAfterMinutes", "0-10080 minutes")
		return nil, false
	}
	if req.Schedule != nil {
		if err := req.Schedule.Validate(); err != nil {
			fieldError(w, "schedule", err.Error())
			return nil, false
		}
	}
	var stored, oldConfig json.RawMessage
	if existing != nil {
		var err error
		if stored, err = s.openSecret(store.TableChannels, existing.ID, existing.Secret); err != nil {
			s.internalError(w, err)
			return nil, false
		}
		oldConfig = existing.Config
	}
	if req.Type == notify.TypeTicket {
		// another ticket system: the tokens of the old one are dropped, the new one needs its own
		stored = notify.TicketSecretForSystem(oldConfig, req.Config, stored)
	}
	if req.Type == notify.TypeWebhook {
		req.Config, req.Secret, stored = webhookURLToSecret(req.Config, req.Secret, oldConfig, stored)
	}
	if existing != nil {
		if f := notify.SecretRetargeted(req.Type, oldConfig, req.Config, stored, req.Secret); f != "" {
			secretRequired(w, f)
			return nil, false
		}
	}
	merged, err := mergeSecret(stored, req.Secret)
	if err == nil {
		err = notify.Validate(req.Type, req.Config, merged, true)
	}
	var fe *notify.FieldError
	if errors.As(err, &fe) {
		fieldError(w, fe.Field, fe.Message)
		return nil, false
	}
	if err != nil {
		s.internalError(w, err)
		return nil, false
	}
	if req.Type == notify.TypeTicket {
		// a ticket channel has no daily summary; "resolved" follows what it does on the all-clear
		var cfg notify.TicketConfig
		_ = json.Unmarshal(req.Config, &cfg)
		req.Digest, req.SendResolved = false, cfg.OnResolve != notify.OnResolveNone
	}
	if req.Type == notify.TypeWebhook {
		var sec notify.WebhookSecret
		_ = json.Unmarshal(merged, &sec)
		req.Config, _ = json.Marshal(notify.WebhookConfig{URLHint: notify.MaskURL(sec.URL)})
	}
	return merged, true
}

func (s *Server) channelInput(req channelRequest, merged json.RawMessage) store.ChannelInput {
	return store.ChannelInput{
		Name: req.Name, Type: req.Type, Config: req.Config, SealSecret: s.sealFor(store.TableChannels, merged), Enabled: req.Enabled,
		MinSeverity: req.MinSeverity, TenantID: req.TenantID, Locale: req.Locale, SendResolved: req.SendResolved,
		EscalateAfterMinutes: req.EscalateAfterMinutes, Schedule: req.Schedule, Digest: req.Digest,
	}
}

func (s *Server) createChannel(w http.ResponseWriter, r *http.Request) {
	var req channelRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	secret, ok := s.validateChannel(w, &req, nil)
	if !ok {
		return
	}
	id, err := s.opt.Store.CreateChannel(r.Context(), s.channelInput(req, secret))
	if errors.Is(err, store.ErrInUse) {
		fieldError(w, "tenantId", "unknown tenant")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "channel.created", req.Name, map[string]any{"type": req.Type})
	s.writeChannel(w, r, id, http.StatusCreated)
}

func (s *Server) updateChannel(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req channelRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	existing, err := s.opt.Store.Channel(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	req.Type = existing.Type // the type of a channel cannot change
	secret, ok := s.validateChannel(w, &req, &existing)
	if !ok {
		return
	}
	if err := s.opt.Store.UpdateChannel(r.Context(), id, s.channelInput(req, secret)); errors.Is(err, store.ErrInUse) {
		fieldError(w, "tenantId", "unknown tenant")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "channel.updated", req.Name, nil)
	s.writeChannel(w, r, id, http.StatusOK)
}

func (s *Server) writeChannel(w http.ResponseWriter, r *http.Request, id int64, status int) {
	ch, err := s.opt.Store.Channel(r.Context(), id)
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, status, maskChannel(ch))
}

func (s *Server) deleteChannel(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if err := s.opt.Store.DeleteChannel(r.Context(), id); errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "channel.deleted", r.PathValue("id"), nil)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) testChannel(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	ch, err := s.opt.Store.Channel(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "channel.tested", ch.Name, nil)
	if err := s.opt.Notifier.Test(r.Context(), ch); err != nil {
		apiError(w, http.StatusBadGateway, "delivery_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ---------- notification settings ----------

func (s *Server) getNotificationSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"settings":      s.opt.Notifier.Settings(r.Context()),
		"bundledNtfy":   s.opt.NtfyAppPassword != "",
		"ntfyTopicHint": secrets.NtfyTopicPrefix + "alerts",
		"ntfyPublicUrl": s.opt.NtfyPublicURL,
		"ntfyPort":      s.opt.NtfyPublicPort,
	})
}

func (s *Server) putNotificationSettings(w http.ResponseWriter, r *http.Request) {
	var req alerting.Settings
	if !decodeJSON(w, r, &req) {
		return
	}
	req.BaseURL = strings.TrimRight(strings.TrimSpace(req.BaseURL), "/")
	if !alerting.BaseURLValid(req.BaseURL) {
		fieldError(w, "baseUrl", "must be an absolute http(s) URL")
		return
	}
	if req.RepeatMinutes < 0 || req.RepeatMinutes > 7*24*60 {
		fieldError(w, "repeatMinutes", "0-10080")
		return
	}
	if req.RepeatSeverity == "" {
		req.RepeatSeverity = notify.SeverityCritical
	}
	if !req.RepeatSeverity.Valid() {
		fieldError(w, "repeatSeverity", "info, warning or critical")
		return
	}
	if req.DigestTime == "" {
		req.DigestTime = alerting.DefaultSettings().DigestTime
	}
	if !alerting.DigestTimeValid(req.DigestTime) {
		fieldError(w, "digestTime", "HH:MM")
		return
	}
	if req.IncidentWindowMinutes == 0 {
		req.IncidentWindowMinutes = alerting.DefaultSettings().IncidentWindowMinutes
	}
	if req.IncidentWindowMinutes < 1 || req.IncidentWindowMinutes > 60 {
		fieldError(w, "incidentWindowMinutes", "1-60")
		return
	}
	if _, err := time.LoadLocation(req.Timezone); err != nil || req.Timezone == "" {
		fieldError(w, "timezone", "unknown time zone")
		return
	}
	uid := currentUser(r).ID
	if err := s.opt.Store.PutSetting(r.Context(), alerting.SettingsKey, req, &uid); err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "settings.notifications_updated", "", nil)
	s.getNotificationSettings(w, r)
}

// revealNtfyApp shows the login for subscribing to the bundled ntfy server in the app.
func (s *Server) revealNtfyApp(w http.ResponseWriter, r *http.Request) {
	if s.opt.NtfyAppPassword == "" {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	s.audit(r, "settings.ntfy_credentials_revealed", "", nil)
	writeJSON(w, http.StatusOK, map[string]string{
		"username": secrets.NtfyAppUser, "password": s.opt.NtfyAppPassword, "topicPrefix": secrets.NtfyTopicPrefix,
	})
}
