// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package alerting

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"ironwatch/internal/branding"
	"ironwatch/internal/notify"
	"ironwatch/internal/store"
	"ironwatch/internal/vault"
)

// SettingsKey stores notification-wide settings.
const SettingsKey = "notifications"

type Settings struct {
	// BaseURL of the web UI, used for links in notifications.
	BaseURL string `json:"baseUrl"`
	// RepeatMinutes re-sends firing, unacknowledged alerts of at least RepeatSeverity; 0 = never.
	RepeatMinutes int `json:"repeatMinutes"`
	// RepeatSeverity: only alerts this severe are repeated (default critical) – a warning is sent once.
	RepeatSeverity notify.Severity `json:"repeatSeverity"`
	// DigestTime is the local time ("08:00") of the daily summary for channels with Digest.
	DigestTime string `json:"digestTime"`
	// Timezone for times in notifications (IANA name).
	Timezone string `json:"timezone"`
	// Incidents groups alerts with the same cause into one incident that is notified as one message (see incidents.go).
	Incidents bool `json:"incidents"`
	// IncidentWindowMinutes: alerts that start within this time after the last alert of an incident join it; it is
	// also the minimum time between two messages about the same incident on a channel.
	IncidentWindowMinutes int `json:"incidentWindowMinutes"`
}

// DefaultIncidentWindow is the grouping window of incidents unless configured otherwise.
const DefaultIncidentWindow = 5 * time.Minute

func DefaultSettings() Settings {
	return Settings{RepeatMinutes: 240, RepeatSeverity: notify.SeverityCritical, DigestTime: "08:00", Timezone: "Europe/Berlin",
		Incidents: true, IncidentWindowMinutes: int(DefaultIncidentWindow / time.Minute)}
}

// IncidentWindow is the configured grouping window (the default if unset).
func (s Settings) IncidentWindow() time.Duration {
	if s.IncidentWindowMinutes <= 0 {
		return DefaultIncidentWindow
	}
	return time.Duration(s.IncidentWindowMinutes) * time.Minute
}

// DigestTimeValid reports whether t is a time of day "HH:MM".
func DigestTimeValid(t string) bool {
	_, err := time.Parse("15:04", t)
	return err == nil && len(t) == 5
}

// Location returns the configured time zone (UTC if invalid).
func (s Settings) Location() *time.Location {
	loc, err := time.LoadLocation(s.Timezone)
	if err != nil || s.Timezone == "" {
		return time.UTC
	}
	return loc
}

type Notifier struct {
	st    *store.Store
	vault *vault.Vault
	opts  notify.Options
	log   *slog.Logger
	now   func() time.Time
}

func NewNotifier(st *store.Store, v *vault.Vault, opts notify.Options, log *slog.Logger) *Notifier {
	return &Notifier{st: st, vault: v, opts: opts, log: log, now: time.Now}
}

func (n *Notifier) Settings(ctx context.Context) Settings {
	s := DefaultSettings()
	if err := n.st.GetSetting(ctx, SettingsKey, &s); err != nil && !errors.Is(err, store.ErrNotFound) {
		n.log.Warn("notification settings unreadable", "err", err)
	}
	return s
}

// ProductName is the branded product name used in messages.
func (n *Notifier) ProductName(ctx context.Context) string { return n.productName(ctx) }

func (n *Notifier) productName(ctx context.Context) string {
	var bs branding.Settings
	_ = n.st.GetSetting(ctx, branding.SettingsKey, &bs)
	return branding.Effective(bs, nil).ProductName
}

// Sender builds the sender for a stored channel (decrypting its secret).
func (n *Notifier) Sender(ch store.Channel) (notify.Sender, error) {
	var secret json.RawMessage
	if len(ch.Secret) > 0 {
		if err := n.vault.OpenRow(store.TableChannels, ch.ID, ch.Secret, &secret); err != nil {
			return nil, err
		}
	}
	return notify.Build(ch.Type, ch.Config, secret, n.opts)
}

// matches decides whether a channel receives an alert.
func matches(ch store.Channel, a store.Alert, status notify.Status) bool {
	if !ch.Enabled {
		return false
	}
	if status == notify.StatusResolved && !ch.SendResolved {
		return false
	}
	if notify.Severity(a.Severity).Rank() < notify.Severity(ch.MinSeverity).Rank() {
		return false
	}
	// tenant-specific channels only receive alerts of their tenant (never platform alerts)
	if ch.TenantSlug != nil && *ch.TenantSlug != a.Tenant {
		return false
	}
	return true
}

// repeatEvery is how often a firing, unacknowledged alert is sent again on a channel (0 = once).
func repeatEvery(settings Settings, a store.Alert) time.Duration {
	if notify.Severity(a.Severity).Rank() < settings.RepeatSeverity.Rank() {
		return 0 // sent once; lasting minor conditions are in the daily summary
	}
	return time.Duration(settings.RepeatMinutes) * time.Minute
}

// firingSince is when an alert started firing.
func firingSince(a store.Alert) time.Time {
	if a.FiringAt != nil {
		return *a.FiringAt
	}
	return a.StartedAt
}

// dueOn decides whether a channel is to be notified about a firing alert now: the channel matches, its escalation
// delay has passed (escalation only while the alert is unacknowledged), it is within its on-call hours, and it was
// not notified about this alert yet (prev nil) or the repeat interval has passed. escalated: ch is an escalation step.
func dueOn(ch store.Channel, a store.Alert, prev *store.AlertNotification, every time.Duration, loc *time.Location, now time.Time) (due, escalated bool) {
	if !matches(ch, a, notify.StatusFiring) {
		return false, false
	}
	delay := time.Duration(ch.EscalateAfterMinutes) * time.Minute
	if now.Sub(firingSince(a)) < delay || (delay > 0 && a.AckedAt != nil) || !ch.Schedule.Active(now, loc) {
		return false, false
	}
	if prev != nil && (every <= 0 || now.Sub(prev.Last) < every) {
		return false, false
	}
	return true, delay > 0
}

// Dispatch notifies a firing alert on every channel that is due (see dueOn). Calling it again in the same cycle
// sends nothing twice.
func (n *Notifier) Dispatch(ctx context.Context, a store.Alert) {
	channels, err := n.st.ListChannels(ctx)
	if err != nil {
		n.log.Error("load channels failed", "err", err)
		return
	}
	logs, err := n.st.AlertNotifications(ctx, []int64{a.ID})
	if err != nil {
		n.log.Error("load notification log failed", "err", err)
		return
	}
	sent := map[int64]store.AlertNotification{}
	for _, l := range logs[a.ID] {
		sent[l.ChannelID] = l
	}
	settings := n.Settings(ctx)
	loc := settings.Location()
	every := repeatEvery(settings, a)
	product := n.productName(ctx)
	now := n.now()

	var wg sync.WaitGroup
	notified := false
	for _, ch := range channels {
		if ch.Type == notify.TypeTicket {
			continue // tickets are opened per incident (DispatchIncident)
		}
		var prev *store.AlertNotification
		if l, ok := sent[ch.ID]; ok {
			prev = &l
		}
		due, escalated := dueOn(ch, a, prev, every, loc, now)
		if !due {
			continue
		}
		msg := Render(ch.Locale, a, notify.StatusFiring, product, settings.BaseURL, loc, now)
		if escalated {
			msg.Body += "\n" + escalationLine(ch.Locale, now.Sub(firingSince(a)))
		}
		if err := n.st.RecordAlertNotification(ctx, a.ID, ch.ID, now); err != nil {
			n.log.Warn("record notification failed", "alert", a.ID, "channel", ch.Name, "err", err)
		}
		notified = true
		wg.Add(1)
		go func() {
			defer wg.Done()
			n.deliver(ctx, ch, msg)
		}()
	}
	wg.Wait()
	if notified {
		if err := n.st.MarkAlertNotified(ctx, a.ID, now); err != nil {
			n.log.Warn("mark notified failed", "alert", a.ID, "err", err)
		}
	}
}

// Resolved tells every channel that was notified about the alert (and wants it) that the problem is gone.
func (n *Notifier) Resolved(ctx context.Context, a store.Alert) {
	channels, err := n.st.ListChannels(ctx)
	if err != nil {
		n.log.Error("load channels failed", "err", err)
		return
	}
	logs, err := n.st.AlertNotifications(ctx, []int64{a.ID})
	if err != nil {
		n.log.Error("load notification log failed", "err", err)
		return
	}
	sent := map[int64]bool{}
	for _, l := range logs[a.ID] {
		sent[l.ChannelID] = true
	}
	settings := n.Settings(ctx)
	product := n.productName(ctx)
	now := n.now()
	var wg sync.WaitGroup
	for _, ch := range channels {
		if !sent[ch.ID] || ch.Type == notify.TypeTicket {
			continue
		}
		// told once per channel (several instances; see IncidentResolved)
		if claimed, err := n.st.ClaimResolvedNotice(ctx, ch.ID, []int64{a.ID}, now); err != nil || len(claimed) == 0 {
			continue
		}
		if !matches(ch, a, notify.StatusResolved) {
			continue
		}
		msg := Render(ch.Locale, a, notify.StatusResolved, product, settings.BaseURL, settings.Location(), now)
		wg.Add(1)
		go func() {
			defer wg.Done()
			n.deliver(ctx, ch, msg)
		}()
	}
	wg.Wait()
}

// Test sends a test message to one channel and returns the delivery error.
func (n *Notifier) Test(ctx context.Context, ch store.Channel) error {
	settings := n.Settings(ctx)
	msg := RenderTest(ch.Locale, n.productName(ctx), settings.BaseURL)
	return n.deliver(ctx, ch, msg)
}

// Digest sends the daily summary of open alerts to the channels that want it, once the configured local time
// has passed: once per channel and day (also with several cores), nothing on a day without open alerts. The
// summary lists all severities, so hints that are below a channel's minimum severity are not lost.
func (n *Notifier) Digest(ctx context.Context, open []store.Alert) {
	settings := n.Settings(ctx)
	loc := settings.Location()
	at, err := time.Parse("15:04", settings.DigestTime)
	if err != nil {
		return
	}
	now := n.now()
	local := now.In(loc)
	if local.Hour()*60+local.Minute() < at.Hour()*60+at.Minute() {
		return
	}
	day := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, time.UTC)
	channels, err := n.st.ListChannels(ctx)
	if err != nil {
		n.log.Error("load channels failed", "err", err)
		return
	}
	product := n.productName(ctx)
	var wg sync.WaitGroup
	for _, ch := range channels {
		if !ch.Enabled || !ch.Digest || ch.Type == notify.TypeTicket || (ch.DigestSentOn != nil && !ch.DigestSentOn.Before(day)) {
			continue
		}
		var list []store.Alert
		for _, a := range open {
			if a.Status == "firing" && (ch.TenantSlug == nil || *ch.TenantSlug == a.Tenant) {
				list = append(list, a)
			}
		}
		if sent, err := n.st.MarkDigestSent(ctx, ch.ID, day); err != nil || !sent {
			continue
		}
		if len(list) == 0 {
			continue
		}
		sort.SliceStable(list, func(i, j int) bool {
			ri, rj := notify.Severity(list[i].Severity).Rank(), notify.Severity(list[j].Severity).Rank()
			if ri != rj {
				return ri > rj
			}
			return list[i].StartedAt.Before(list[j].StartedAt)
		})
		more := 0
		if len(list) > digestMax {
			more, list = len(list)-digestMax, list[:digestMax]
		}
		msg := RenderDigest(ch.Locale, list, product, settings.BaseURL, loc, now)
		if more > 0 {
			msg.Body += "\n" + fmt.Sprintf(lang(ch.Locale)["digestMore"], more)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			n.deliver(ctx, ch, msg)
		}()
	}
	wg.Wait()
}

func (n *Notifier) deliver(ctx context.Context, ch store.Channel, msg notify.Message) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	sender, err := n.Sender(ch)
	if err == nil {
		err = sender.Send(ctx, msg)
	}
	if err != nil {
		n.log.Warn("notification failed", "channel", ch.Name, "type", ch.Type, "err", err)
	}
	if rerr := n.st.RecordDelivery(ctx, ch.ID, err); rerr != nil {
		n.log.Warn("record delivery failed", "err", rerr)
	}
	return err
}

// BaseURLValid accepts empty or absolute http(s) URLs.
func BaseURLValid(u string) bool {
	return u == "" || strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://")
}
