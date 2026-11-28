// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"ironwatch/internal/auth"
	"ironwatch/internal/notify"
	"ironwatch/internal/store"
	"ironwatch/internal/upstream"
	"ironwatch/internal/watchdog"
)

// WatchdogSettingsKey stores the watchdog configuration.
const WatchdogSettingsKey = "watchdog"

// WatchdogSettings are edited in the web UI; the token is stored as hash only.
type WatchdogSettings struct {
	Enabled         bool       `json:"enabled"`
	ChannelIDs      []int64    `json:"channelIds"`
	IntervalSeconds int        `json:"intervalSeconds"`
	FailAfter       int        `json:"failAfter"`
	RepeatMinutes   int        `json:"repeatMinutes"`
	Locale          string     `json:"locale"`
	TokenHash       string     `json:"tokenHash,omitempty"`
	TokenPrefix     string     `json:"tokenPrefix,omitempty"`
	TokenCreatedAt  *time.Time `json:"tokenCreatedAt,omitempty"`
}

func defaultWatchdogSettings() WatchdogSettings {
	return WatchdogSettings{IntervalSeconds: watchdog.DefaultInterval, FailAfter: watchdog.DefaultFailAfter,
		RepeatMinutes: watchdog.DefaultRepeat, Locale: "de", ChannelIDs: []int64{}}
}

func (s *Server) watchdogSettings(ctx context.Context) (WatchdogSettings, error) {
	st := defaultWatchdogSettings()
	err := s.opt.Store.GetSetting(ctx, WatchdogSettingsKey, &st)
	if errors.Is(err, store.ErrNotFound) {
		err = nil
	}
	if st.ChannelIDs == nil {
		st.ChannelIDs = []int64{}
	}
	return st, err
}

// watchdogContact remembers the last check by the watchdog (in memory; a restart starts a grace period).
type watchdogContact struct {
	at time.Time
	ip string
}

func (s *Server) lastWatchdogContact() (time.Time, string) {
	s.wdMu.Lock()
	defer s.wdMu.Unlock()
	return s.wdContact.at, s.wdContact.ip
}

// WatchdogComponent reports the watchdog as platform component: down when it is
// enabled but has not checked in for three intervals (plus a minute).
func (s *Server) WatchdogComponent(ctx context.Context) (upstream.ComponentStatus, bool) {
	st, err := s.watchdogSettings(ctx)
	if err != nil || !st.Enabled || st.TokenHash == "" {
		return upstream.ComponentStatus{}, false
	}
	limit := time.Duration(st.IntervalSeconds)*3*time.Second + time.Minute
	at, _ := s.lastWatchdogContact()
	ref := at
	if ref.IsZero() || ref.Before(s.started) {
		ref = s.started // grace period after a restart of Ironwatch
	}
	c := upstream.ComponentStatus{ID: "watchdog", State: upstream.StateUp}
	if time.Since(ref) > limit {
		c.State = upstream.StateDown
		c.Error = "no check by the watchdog since " + ref.UTC().Format(time.RFC3339)
	}
	if !at.IsZero() {
		c.Details = map[string]any{"lastCheckSeconds": int64(time.Since(at).Seconds())}
	}
	return c, true
}

func (s *Server) getWatchdog(w http.ResponseWriter, r *http.Request) {
	st, err := s.watchdogSettings(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	at, ip := s.lastWatchdogContact()
	resp := map[string]any{
		"settings": map[string]any{
			"enabled": st.Enabled, "channelIds": st.ChannelIDs, "intervalSeconds": st.IntervalSeconds,
			"failAfter": st.FailAfter, "repeatMinutes": st.RepeatMinutes, "locale": st.Locale,
		},
		"hasToken":       st.TokenHash != "",
		"tokenPrefix":    st.TokenPrefix,
		"tokenCreatedAt": st.TokenCreatedAt,
		"lastContact":    nil,
		"lastContactIp":  ip,
	}
	if !at.IsZero() {
		resp["lastContact"] = at.UTC()
	}
	if c, ok := s.WatchdogComponent(r.Context()); ok {
		resp["state"] = c.State
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) putWatchdog(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled         bool    `json:"enabled"`
		ChannelIDs      []int64 `json:"channelIds"`
		IntervalSeconds int     `json:"intervalSeconds"`
		FailAfter       int     `json:"failAfter"`
		RepeatMinutes   int     `json:"repeatMinutes"`
		Locale          string  `json:"locale"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	switch {
	case req.IntervalSeconds < 15 || req.IntervalSeconds > 900:
		fieldError(w, "intervalSeconds", "15-900")
		return
	case req.FailAfter < 1 || req.FailAfter > 20:
		fieldError(w, "failAfter", "1-20")
		return
	case req.RepeatMinutes < 0 || req.RepeatMinutes > 7*24*60:
		fieldError(w, "repeatMinutes", "0-10080")
		return
	case req.Locale != "de" && req.Locale != "en":
		fieldError(w, "locale", "de or en")
		return
	}
	channels, err := s.opt.Store.ListChannels(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	ids := []int64{}
	for _, id := range req.ChannelIDs {
		i := slices.IndexFunc(channels, func(c store.Channel) bool { return c.ID == id })
		if i < 0 {
			fieldError(w, "channelIds", "unknown channel")
			return
		}
		if usesBundledNtfy(channels[i]) {
			fieldError(w, "channelIds", "the built-in push server runs on the Ironwatch host and fails with it")
			return
		}
		if channels[i].Type == notify.TypeTicket {
			fieldError(w, "channelIds", "ticket channels open tickets per incident only")
			return
		}
		if !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	if req.Enabled && len(ids) == 0 {
		fieldError(w, "channelIds", "choose at least one channel")
		return
	}
	st, err := s.watchdogSettings(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	st.Enabled, st.ChannelIDs, st.IntervalSeconds, st.FailAfter, st.RepeatMinutes, st.Locale =
		req.Enabled, ids, req.IntervalSeconds, req.FailAfter, req.RepeatMinutes, req.Locale
	uid := currentUser(r).ID
	if err := s.opt.Store.PutSetting(r.Context(), WatchdogSettingsKey, st, &uid); err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "settings.watchdog", "", map[string]any{"enabled": st.Enabled, "channels": ids})
	s.getWatchdog(w, r)
}

func usesBundledNtfy(c store.Channel) bool {
	if c.Type != notify.TypeNtfy {
		return false
	}
	var cfg notify.NtfyConfig
	_ = json.Unmarshal(c.Config, &cfg)
	return cfg.ServerURL == ""
}

// createWatchdogToken issues a new token (the old one stops working) and shows it once.
func (s *Server) createWatchdogToken(w http.ResponseWriter, r *http.Request) {
	plain, err := auth.NewSessionToken()
	if err != nil {
		s.internalError(w, err)
		return
	}
	token := "iww_" + plain
	st, err := s.watchdogSettings(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	now := time.Now().UTC()
	st.TokenHash, st.TokenPrefix, st.TokenCreatedAt = hex.EncodeToString(auth.HashToken(token)), token[:10], &now
	uid := currentUser(r).ID
	if err := s.opt.Store.PutSetting(r.Context(), WatchdogSettingsKey, st, &uid); err != nil {
		s.internalError(w, err)
		return
	}
	s.audit(r, "watchdog.token.created", st.TokenPrefix, nil)
	writeJSON(w, http.StatusCreated, map[string]any{"token": token, "prefix": st.TokenPrefix})
}

// watchdogAuth checks the bearer token of the watchdog and records the contact.
func (s *Server) watchdogAuth(w http.ResponseWriter, r *http.Request) (WatchdogSettings, bool) {
	st, err := s.watchdogSettings(r.Context())
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if err != nil || !ok || st.TokenHash == "" || !st.Enabled ||
		subtle.ConstantTimeCompare([]byte(hex.EncodeToString(auth.HashToken(token))), []byte(st.TokenHash)) != 1 {
		apiError(w, http.StatusUnauthorized, "unauthenticated", "invalid token or watchdog disabled")
		return st, false
	}
	s.wdMu.Lock()
	s.wdContact = watchdogContact{at: time.Now(), ip: clientIP(r)}
	s.wdMu.Unlock()
	return st, true
}

// watchdogStatus answers the watchdog's check: database and alert engine.
func (s *Server) watchdogStatus(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.watchdogAuth(w, r); !ok {
		return
	}
	res := watchdog.Status{OK: true, Problems: []string{}, Checked: time.Now().UTC()}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := s.opt.Store.Ping(ctx); err != nil {
		res.OK = false
		res.Problems = append(res.Problems, watchdog.ProblemDatabase)
	} else {
		res.Database = true
		res.Maintenance = []watchdog.Window{}
		if list, err := s.opt.Store.MaintenanceSince(ctx, res.Checked); err == nil {
			for _, m := range list {
				if m.Tenant == "" {
					res.Maintenance = append(res.Maintenance, watchdog.Window{Start: m.StartsAt.UTC(), End: m.EndsAt.UTC()})
				}
			}
		} else {
			res.Maintenance = nil
		}
	}
	if s.opt.EngineLastRun != nil {
		res.Engine = s.opt.EngineLastRun()
		ref := res.Engine
		if ref.IsZero() {
			ref = s.started
		}
		if time.Since(ref) > watchdog.EngineStaleAfter {
			res.OK = false
			res.Problems = append(res.Problems, watchdog.ProblemAlertEngine)
		}
	}
	writeJSON(w, http.StatusOK, res)
}

// watchdogConfig hands the watchdog its settings and the chosen channels with decrypted secrets.
func (s *Server) watchdogConfig(w http.ResponseWriter, r *http.Request) {
	st, ok := s.watchdogAuth(w, r)
	if !ok {
		return
	}
	channels, err := s.opt.Store.ListChannels(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	ns := s.opt.Notifier.Settings(r.Context())
	cfg := watchdog.Config{
		Product: s.opt.Notifier.ProductName(r.Context()), BaseURL: ns.BaseURL, Locale: st.Locale, Timezone: ns.Timezone,
		IntervalSeconds: st.IntervalSeconds, FailAfter: st.FailAfter, RepeatMinutes: st.RepeatMinutes, Channels: []watchdog.Channel{},
	}
	for _, c := range channels {
		if !slices.Contains(st.ChannelIDs, c.ID) || usesBundledNtfy(c) || c.Type == notify.TypeTicket {
			continue
		}
		secret, err := s.openSecret(store.TableChannels, c.ID, c.Secret)
		if err != nil {
			s.internalError(w, err)
			return
		}
		config := c.Config
		if c.Type == notify.TypeWebhook {
			// a watchdog of an older version reads the URL from the config
			var sec notify.WebhookSecret
			if json.Unmarshal(secret, &sec) == nil && sec.URL != "" {
				config, _ = json.Marshal(notify.WebhookConfig{URL: sec.URL})
			}
		}
		cfg.Channels = append(cfg.Channels, watchdog.Channel{Name: c.Name, Type: c.Type, Config: config, Secret: secret})
	}
	writeJSON(w, http.StatusOK, cfg)
}
