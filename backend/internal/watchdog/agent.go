// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package watchdog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"ironwatch/internal/notify"
)

// configRefresh is how often the cached configuration is renewed while Ironwatch is healthy.
const configRefresh = 10 * time.Minute

// Agent is the watchdog process: it checks Ironwatch and notifies on outages.
type Agent struct {
	BaseURL   string // Ironwatch address
	Token     func() (string, error)
	StateFile string // cached configuration
	Host      string // name of the watchdog host (shown in messages)
	HTTP      *http.Client
	Log       *slog.Logger
	Now       func() time.Time
	// Build creates a sender for a channel (notify.Build in production).
	Build func(ch Channel) (notify.Sender, error)

	cfg          *Config
	fails        int
	firstFail    time.Time
	down         bool
	lastNotified time.Time
	lastReason   string
}

// Interval returns the check interval of the current configuration.
func (a *Agent) Interval() time.Duration {
	if a.cfg == nil || a.cfg.IntervalSeconds < 10 {
		return DefaultInterval * time.Second
	}
	return time.Duration(a.cfg.IntervalSeconds) * time.Second
}

// Run checks until ctx is cancelled.
func (a *Agent) Run(ctx context.Context) {
	for {
		a.Tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(a.Interval()):
		}
	}
}

// Tick runs one check and sends notifications on state changes.
func (a *Agent) Tick(ctx context.Context) {
	now := a.Now()
	if a.cfg == nil {
		a.loadState()
	}
	if a.cfg == nil {
		cfg, err := a.fetchConfig(ctx)
		if err != nil {
			a.Log.Warn("no configuration yet – cannot notify until Ironwatch has been reachable once", "err", err)
			return
		}
		a.setConfig(cfg)
		a.notifyAll(ctx, a.startedMessage())
		return
	}

	reason := a.check(ctx)
	if reason == "" {
		if a.down {
			a.notifyAll(ctx, a.recoveredMessage(now))
			a.Log.Info("Ironwatch recovered", "outage", now.Sub(a.firstFail).Round(time.Second))
		}
		a.fails, a.down, a.lastReason = 0, false, ""
		if now.Sub(a.cfg.FetchedAt) > configRefresh {
			if cfg, err := a.fetchConfig(ctx); err == nil {
				a.setConfig(cfg)
			} else {
				a.Log.Warn("configuration not refreshed", "err", err)
			}
		}
		return
	}

	a.fails++
	if a.fails == 1 {
		a.firstFail = now
	}
	a.Log.Warn("check failed", "reason", reason, "consecutive", a.fails)
	if a.inMaintenance(now) {
		// planned maintenance: no outage or reminder messages; if Ironwatch is still
		// down when the window ends, the outage is reported then
		a.Log.Info("in maintenance window, not notified")
		return
	}
	failAfter := max(a.cfg.FailAfter, 1)
	repeat := time.Duration(a.cfg.RepeatMinutes) * time.Minute
	switch {
	case !a.down && a.fails >= failAfter:
		a.down, a.lastReason = true, reason
		a.notifyAll(ctx, a.downMessage(reason, false))
	case a.down && (reason != a.lastReason || (repeat > 0 && now.Sub(a.lastNotified) >= repeat)):
		a.lastReason = reason
		a.notifyAll(ctx, a.downMessage(reason, true))
	}
}

// check returns "" when Ironwatch is healthy, otherwise a problem description.
func (a *Agent) check(ctx context.Context) string {
	var st Status
	if err := a.get(ctx, "/watchdog/status", &st); err != nil {
		var he *httpError
		if errors.As(err, &he) && he.status == http.StatusUnauthorized {
			return reasonToken
		}
		return reasonUnreachable + err.Error()
	}
	if st.Maintenance != nil {
		a.updateMaintenance(st.Maintenance)
	}
	if st.OK {
		return ""
	}
	return strings.Join(st.Problems, ",")
}

// updateMaintenance keeps the known global maintenance windows (cached with the configuration).
func (a *Agent) updateMaintenance(w []Window) {
	if slices.Equal(a.cfg.Maintenance, w) {
		return
	}
	c := *a.cfg
	c.Maintenance = w
	a.setConfig(&c)
}

func (a *Agent) inMaintenance(t time.Time) bool {
	for _, w := range a.cfg.Maintenance {
		if !t.Before(w.Start) && t.Before(w.End) {
			return true
		}
	}
	return false
}

type httpError struct {
	status int
	body   string
}

func (e *httpError) Error() string {
	if e.body == "" {
		return fmt.Sprintf("HTTP %d", e.status)
	}
	return fmt.Sprintf("HTTP %d %s", e.status, e.body)
}

// Reasons besides the problem codes of the status endpoint (translated in describe).
const (
	reasonUnreachable = "unreachable:"
	reasonToken       = "token_rejected"
)

func (a *Agent) get(ctx context.Context, path string, out any) error {
	token, err := a.Token()
	if err != nil {
		return fmt.Errorf("token: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(a.BaseURL, "/")+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token))
	resp, err := a.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
		return &httpError{status: resp.StatusCode, body: strings.TrimSpace(string(b))}
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(out); err != nil {
		// typically the web UI answering because /watchdog/ is not forwarded to Ironwatch
		return fmt.Errorf("unexpected answer (not JSON) from %s", path)
	}
	return nil
}

func (a *Agent) fetchConfig(ctx context.Context) (*Config, error) {
	var c Config
	if err := a.get(ctx, "/watchdog/config", &c); err != nil {
		return nil, err
	}
	c.FetchedAt = a.Now()
	if a.cfg != nil {
		c.Maintenance = a.cfg.Maintenance // comes with the status, not the configuration
	}
	return &c, nil
}

func (a *Agent) setConfig(c *Config) {
	a.cfg = c
	if a.StateFile == "" {
		return
	}
	b, err := json.Marshal(c)
	if err == nil {
		_ = os.MkdirAll(filepath.Dir(a.StateFile), 0o700)
		tmp := a.StateFile + ".tmp"
		if err = os.WriteFile(tmp, b, 0o600); err == nil {
			err = os.Rename(tmp, a.StateFile)
		}
	}
	if err != nil {
		a.Log.Warn("configuration not cached", "err", err)
	}
}

func (a *Agent) loadState() {
	if a.StateFile == "" {
		return
	}
	b, err := os.ReadFile(a.StateFile)
	if err != nil {
		return
	}
	var c Config
	if json.Unmarshal(b, &c) == nil {
		a.cfg = &c
	}
}

func (a *Agent) notifyAll(ctx context.Context, m notify.Message) {
	a.lastNotified = a.Now()
	if len(a.cfg.Channels) == 0 {
		a.Log.Warn("no notification channel configured", "title", m.Title)
		return
	}
	for _, ch := range a.cfg.Channels {
		s, err := a.Build(ch)
		if err == nil {
			sctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			err = s.Send(sctx, m)
			cancel()
		}
		if err != nil {
			a.Log.Error("notification failed", "channel", ch.Name, "err", err)
		} else {
			a.Log.Info("notification sent", "channel", ch.Name, "title", m.Title)
		}
	}
}

// ---------- messages ----------

var texts = map[string]map[string]string{
	"de": {
		"downTitle":        "%s nicht erreichbar",
		"problemTitle":     "%s gestört",
		"stillDown":        "%s weiterhin gestört",
		"recoveredTitle":   "%s wieder in Ordnung",
		"startedTitle":     "Watchdog für %s aktiv",
		"since":            "Seit %s (%d Prüfungen fehlgeschlagen).",
		"reason":           "Ursache: %s",
		"outage":           "Dauer der Störung: %s",
		reasonUnreachable:  "nicht erreichbar (%s)",
		reasonToken:        "Token abgelehnt (HTTP 401) – wurde das Watchdog-Token erneuert?",
		"started":          "Der Watchdog auf %s prüft %s jetzt alle %d Sekunden und meldet einen Ausfall über diesen Kanal.",
		"checkedBy":        "Gemeldet vom Watchdog auf %s – unabhängig von %s.",
		ProblemDatabase:    "Datenbank nicht erreichbar",
		ProblemAlertEngine: "Alarm-Engine arbeitet nicht (keine Auswertung seit über 5 Minuten)",
		"timeFormat":       "02.01.2006 15:04 MST",
		"min":              "%d Min.",
		"hour":             "%d Std.",
	},
	"en": {
		"downTitle":        "%s unreachable",
		"problemTitle":     "%s degraded",
		"stillDown":        "%s still degraded",
		"recoveredTitle":   "%s recovered",
		"startedTitle":     "Watchdog for %s active",
		"since":            "Since %s (%d checks failed).",
		"reason":           "Cause: %s",
		"outage":           "Duration of the outage: %s",
		reasonUnreachable:  "unreachable (%s)",
		reasonToken:        "token rejected (HTTP 401) – was the watchdog token renewed?",
		"started":          "The watchdog on %s now checks %s every %d seconds and reports outages through this channel.",
		"checkedBy":        "Reported by the watchdog on %s – independent of %s.",
		ProblemDatabase:    "database unreachable",
		ProblemAlertEngine: "alert engine stuck (no evaluation for more than 5 minutes)",
		"timeFormat":       "2006-01-02 15:04 MST",
		"min":              "%d min",
		"hour":             "%d h",
	},
}

func (a *Agent) t() map[string]string {
	if t, ok := texts[a.cfg.Locale]; ok {
		return t
	}
	return texts["en"]
}

func (a *Agent) product() string {
	if a.cfg.Product != "" {
		return a.cfg.Product
	}
	return "Ironwatch"
}

func (a *Agent) loc() *time.Location {
	if l, err := time.LoadLocation(a.cfg.Timezone); err == nil && a.cfg.Timezone != "" {
		return l
	}
	return time.UTC
}

// describe turns a check result into readable text (problem codes are translated).
func (a *Agent) describe(reason string) string {
	if detail, ok := strings.CutPrefix(reason, reasonUnreachable); ok {
		return fmt.Sprintf(a.t()[reasonUnreachable], detail)
	}
	var parts []string
	for _, code := range strings.Split(reason, ",") {
		if txt, ok := a.t()[code]; ok {
			parts = append(parts, txt)
		} else if code != "" {
			parts = append(parts, code)
		}
	}
	return strings.Join(parts, "; ")
}

func (a *Agent) message(status notify.Status, title string, lines ...string) notify.Message {
	t := a.t()
	lines = append(lines, fmt.Sprintf(t["checkedBy"], a.Host, a.product()))
	return notify.Message{Status: status, Severity: notify.SeverityCritical, Title: title,
		Body: strings.Join(lines, "\n"), Link: a.cfg.BaseURL, Product: a.product()}
}

func (a *Agent) downMessage(reason string, reminder bool) notify.Message {
	t := a.t()
	title := fmt.Sprintf(t["downTitle"], a.product())
	if !strings.HasPrefix(reason, reasonUnreachable) {
		title = fmt.Sprintf(t["problemTitle"], a.product())
	}
	if reminder {
		title = fmt.Sprintf(t["stillDown"], a.product())
	}
	return a.message(notify.StatusFiring, title,
		fmt.Sprintf(t["since"], a.firstFail.In(a.loc()).Format(t["timeFormat"]), a.fails),
		fmt.Sprintf(t["reason"], a.describe(reason)))
}

func (a *Agent) recoveredMessage(now time.Time) notify.Message {
	t := a.t()
	return a.message(notify.StatusResolved, fmt.Sprintf(t["recoveredTitle"], a.product()),
		fmt.Sprintf(t["outage"], a.duration(now.Sub(a.firstFail))))
}

// duration formats an outage length in minutes or hours and minutes.
func (a *Agent) duration(d time.Duration) string {
	t := a.t()
	m := max(int(d.Round(time.Minute).Minutes()), 1)
	if m < 60 {
		return fmt.Sprintf(t["min"], m)
	}
	s := fmt.Sprintf(t["hour"], m/60)
	if m%60 > 0 {
		s += " " + fmt.Sprintf(t["min"], m%60)
	}
	return s
}

func (a *Agent) startedMessage() notify.Message {
	t := a.t()
	m := a.message(notify.StatusTest, fmt.Sprintf(t["startedTitle"], a.product()),
		fmt.Sprintf(t["started"], a.Host, a.BaseURL, int(a.Interval().Seconds())))
	m.Severity = notify.SeverityInfo
	return m
}
