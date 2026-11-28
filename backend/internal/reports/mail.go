// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package reports

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"ironwatch/internal/alerting"
	"ironwatch/internal/branding"
	"ironwatch/internal/notify"
	"ironwatch/internal/store"
)

// Delivery limits of the monthly e-mail.
const (
	maxAttempts = 3
	retryAfter  = time.Hour
)

// ErrNoChannel: the tenant has no usable e-mail channel for reports.
var ErrNoChannel = errors.New("no e-mail channel configured for reports")

// LoadBrand reads the white-label settings and the uploaded logo.
func LoadBrand(ctx context.Context, st *store.Store) (Brand, error) {
	var bs branding.Settings
	if err := st.GetSetting(ctx, branding.SettingsKey, &bs); err != nil && !errors.Is(err, store.ErrNotFound) {
		return Brand{}, err
	}
	assets, err := st.AssetNames(ctx)
	if err != nil {
		return Brand{}, err
	}
	b := Brand{Profile: branding.Effective(bs, assets)}
	if _, ok := assets[branding.AssetLogo]; ok {
		if a, err := st.GetAsset(ctx, branding.AssetLogo); err == nil {
			b.Logo = a.Data
		}
	}
	return b, nil
}

// FileName is the name of the PDF of a report.
func FileName(tenant string, from, to time.Time, loc *time.Location) string {
	if tenant == "" {
		tenant = "all"
	}
	return fmt.Sprintf("availability-%s-%s-%s.pdf", tenant, from.In(loc).Format("2006-01-02"), to.Add(-time.Second).In(loc).Format("2006-01-02"))
}

// Mailer sends the monthly reports.
type Mailer struct {
	St       *store.Store
	Notifier *alerting.Notifier
	Log      *slog.Logger
	Now      func() time.Time
}

func (m *Mailer) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// Run checks every interval whether reports are due until ctx is cancelled.
func (m *Mailer) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		m.RunOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// RunOnce sends the reports of the previous month that are due: from the 1st of a month (in the time zone of the
// notification settings) for every tenant whose e-mail was switched on before that month began. Each month is
// claimed in the database before sending, so it goes out once – also after a restart or with several cores.
func (m *Mailer) RunOnce(ctx context.Context) {
	now := m.now()
	loc := m.Notifier.Settings(ctx).Location()
	from, to := PreviousMonth(now, loc)
	list, err := m.St.ListReportSettings(ctx)
	if err != nil {
		m.Log.Error("report schedules not loaded", "err", err)
		return
	}
	for _, s := range list {
		if !s.Enabled || s.EnabledSince == nil || s.EnabledSince.After(from) {
			continue
		}
		claimed, err := m.St.ClaimReportDelivery(ctx, s.TenantID, from, maxAttempts, retryAfter)
		if err != nil {
			m.Log.Error("report delivery not claimed", "tenant", s.TenantSlug, "err", err)
			continue
		}
		if !claimed {
			continue
		}
		recipients, sendErr := m.Send(ctx, s, from, to)
		if err := m.St.FinishReportDelivery(ctx, s.TenantID, from, sendErr); err != nil {
			m.Log.Error("report delivery not recorded", "tenant", s.TenantSlug, "err", err)
		}
		details := map[string]any{"period": from.In(loc).Format("2006-01"), "recipients": recipients, "locale": s.Locale}
		action := "report.sent"
		if sendErr != nil {
			action, details["error"] = "report.failed", sendErr.Error()
			m.Log.Warn("monthly report not sent", "tenant", s.TenantSlug, "err", sendErr)
		} else {
			m.Log.Info("monthly report sent", "tenant", s.TenantSlug, "period", details["period"])
		}
		if err := m.St.Audit(ctx, nil, "system", action, s.TenantSlug, details, ""); err != nil {
			m.Log.Error("audit log write failed", "err", err, "action", action)
		}
	}
}

// Send builds the report of a tenant for [from, to) and mails it as PDF with the tenant's settings. It returns the
// number of recipients.
func (m *Mailer) Send(ctx context.Context, s store.ReportSettings, from, to time.Time) (int, error) {
	if s.ChannelID == nil {
		return 0, ErrNoChannel
	}
	ch, err := m.St.Channel(ctx, *s.ChannelID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && ch.Type != notify.TypeEmail) {
		return 0, ErrNoChannel
	}
	if err != nil {
		return 0, err
	}
	if len(s.Recipients) > 0 {
		if ch.Config, err = notify.WithEmailRecipients(ch.Config, s.Recipients); err != nil {
			return 0, err
		}
	}
	var cfg notify.EmailConfig
	_ = json.Unmarshal(ch.Config, &cfg)

	settings := m.Notifier.Settings(ctx)
	loc := settings.Location()
	now := m.now()
	list, err := Build(ctx, m.St, []Target{{Slug: s.TenantSlug, Name: s.TenantName, SLATarget: s.SLATarget}}, from, to, now, loc)
	if err != nil {
		return 0, err
	}
	brand, err := LoadBrand(ctx, m.St)
	if err != nil {
		return 0, err
	}
	pdf, err := RenderPDF(list, brand, s.Locale, loc, now)
	if err != nil {
		return 0, err
	}
	msg := MailMessage(list[0], brand, s.Locale, loc, settings.BaseURL)
	msg.Attachments = []notify.Attachment{{Name: FileName(s.TenantSlug, from, to, loc), ContentType: "application/pdf", Data: pdf}}

	sender, err := m.Notifier.Sender(ch)
	if err != nil {
		return 0, err
	}
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 60*time.Second)
	defer cancel()
	return len(cfg.To), sender.Send(sctx, msg)
}

// MailMessage is the text of the report e-mail.
func MailMessage(r Report, brand Brand, locale string, loc *time.Location, baseURL string) notify.Message {
	product := brand.Profile.ProductName
	period := FormatPeriod(locale, r.From, r.To, loc)
	title := period
	if from := r.From.In(loc); from.Day() == 1 && r.To.In(loc).Equal(from.AddDate(0, 1, 0)) {
		title = MonthName(locale, from)
	}
	status := tr(locale, "noData")
	if r.SLAMet != nil {
		status = tr(locale, "slaMissed")
		if *r.SLAMet {
			status = tr(locale, "slaMet")
		}
	}
	lines := []string{
		tr(locale, "mailGreeting"),
		"",
		fmt.Sprintf(tr(locale, "mailIntro"), r.Name, period),
		"",
		fmt.Sprintf(tr(locale, "mailSummary"), FormatPercent(locale, r.Availability), formatTarget(locale, r.SLATarget), status),
		fmt.Sprintf(tr(locale, "mailIncidents"), r.Summary.Incidents, FormatDuration(locale, r.Summary.DowntimeSec),
			FormatDuration(locale, r.Summary.MaintenanceSec)),
		"",
		fmt.Sprintf(tr(locale, "mailFooter"), product),
	}
	msg := notify.Message{Status: notify.StatusDigest, Severity: notify.SeverityInfo, Product: product,
		Title: fmt.Sprintf(tr(locale, "mailSubject"), r.Name, title), Body: strings.Join(lines, "\n")}
	if baseURL != "" {
		msg.Link = strings.TrimRight(baseURL, "/") + "/#/reports"
	}
	return msg
}
