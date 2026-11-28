// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package store

import (
	"context"
	"time"
)

// DefaultSLATarget applies to tenants without their own target (percent).
const DefaultSLATarget = 99.9

// ReportSettings are the SLA target and the monthly report e-mail of a tenant.
type ReportSettings struct {
	TenantID   int64   `json:"tenantId"`
	TenantSlug string  `json:"tenant"`
	TenantName string  `json:"tenantName"`
	SLATarget  float64 `json:"slaTarget"`
	// Enabled sends the report of the previous month on the 1st of every month.
	Enabled    bool     `json:"enabled"`
	ChannelID  *int64   `json:"channelId"`
	Recipients []string `json:"recipients"`
	Locale     string   `json:"locale"`
	// EnabledSince: the first report covers the first full month after it.
	EnabledSince *time.Time      `json:"enabledSince"`
	LastDelivery *ReportDelivery `json:"lastDelivery"`
}

// ReportDelivery is the state of the e-mail for one reported month.
type ReportDelivery struct {
	Period    string    `json:"period"` // YYYY-MM
	Status    string    `json:"status"` // sending | sent | failed
	Attempts  int       `json:"attempts"`
	Error     *string   `json:"error"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// ListReportSettings returns the report settings of all tenants (defaults for tenants without a row).
func (s *Store) ListReportSettings(ctx context.Context) ([]ReportSettings, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT t.id, t.slug, t.name, coalesce(r.sla_target, $1), coalesce(r.enabled, false), r.channel_id,
		       coalesce(r.recipients, '{}'), coalesce(r.locale, 'de'), r.enabled_since,
		       d.period, d.status, d.attempts, d.error, d.updated_at
		FROM tenants t
		LEFT JOIN tenant_reports r ON r.tenant_id = t.id
		LEFT JOIN LATERAL (SELECT period, status, attempts, error, updated_at FROM report_deliveries
		                   WHERE tenant_id = t.id ORDER BY period DESC LIMIT 1) d ON true
		ORDER BY t.name`, DefaultSLATarget)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ReportSettings{}
	for rows.Next() {
		var r ReportSettings
		var period *time.Time
		var status *string
		var attempts *int
		var derr *string
		var updated *time.Time
		if err := rows.Scan(&r.TenantID, &r.TenantSlug, &r.TenantName, &r.SLATarget, &r.Enabled, &r.ChannelID,
			&r.Recipients, &r.Locale, &r.EnabledSince, &period, &status, &attempts, &derr, &updated); err != nil {
			return nil, err
		}
		if period != nil && status != nil && attempts != nil && updated != nil {
			r.LastDelivery = &ReportDelivery{Period: period.Format("2006-01"), Status: *status, Attempts: *attempts, Error: derr, UpdatedAt: *updated}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ReportSettingsFor returns the settings of one tenant.
func (s *Store) ReportSettingsFor(ctx context.Context, tenantID int64) (ReportSettings, error) {
	all, err := s.ListReportSettings(ctx)
	if err != nil {
		return ReportSettings{}, err
	}
	for _, r := range all {
		if r.TenantID == tenantID {
			return r, nil
		}
	}
	return ReportSettings{}, ErrNotFound
}

// SaveReportSettings stores target and e-mail settings of a tenant. enabled_since is set when the e-mail is
// switched on (and kept while it stays on).
func (s *Store) SaveReportSettings(ctx context.Context, in ReportSettings) error {
	if in.Recipients == nil {
		in.Recipients = []string{}
	}
	return affected(s.pool.Exec(ctx, `
		INSERT INTO tenant_reports (tenant_id, sla_target, enabled, channel_id, recipients, locale, enabled_since, updated_at)
		SELECT id, $2, $3, $4, $5, $6, CASE WHEN $3 THEN now() END, now() FROM tenants WHERE id = $1
		ON CONFLICT (tenant_id) DO UPDATE SET
			sla_target = EXCLUDED.sla_target, enabled = EXCLUDED.enabled, channel_id = EXCLUDED.channel_id,
			recipients = EXCLUDED.recipients, locale = EXCLUDED.locale, updated_at = now(),
			enabled_since = CASE WHEN NOT EXCLUDED.enabled THEN NULL
			                     WHEN tenant_reports.enabled THEN tenant_reports.enabled_since
			                     ELSE now() END`,
		in.TenantID, in.SLATarget, in.Enabled, in.ChannelID, in.Recipients, in.Locale))
}

// ClaimReportDelivery reserves the e-mail of a tenant's month before it is sent: true if this caller may send it.
// A month is claimed once; only failed attempts are retried (up to maxAttempts, at most every retryAfter). A send
// interrupted by a crash stays "sending" and is not repeated – a report must not arrive twice.
func (s *Store) ClaimReportDelivery(ctx context.Context, tenantID int64, period time.Time, maxAttempts int, retryAfter time.Duration) (bool, error) {
	tag, err := s.pool.Exec(ctx, `
		INSERT INTO report_deliveries (tenant_id, period, status) VALUES ($1, $2, 'sending')
		ON CONFLICT (tenant_id, period) DO UPDATE SET status = 'sending', attempts = report_deliveries.attempts + 1,
			error = NULL, updated_at = now()
		WHERE report_deliveries.status = 'failed' AND report_deliveries.attempts < $3
		  AND report_deliveries.updated_at <= now() - make_interval(secs => $4)`,
		tenantID, period.Format("2006-01-02"), maxAttempts, retryAfter.Seconds())
	if err != nil {
		return false, mapErr(err)
	}
	return tag.RowsAffected() == 1, nil
}

// FinishReportDelivery records the outcome of a claimed delivery.
func (s *Store) FinishReportDelivery(ctx context.Context, tenantID int64, period time.Time, deliveryErr error) error {
	status, msg := "sent", (*string)(nil)
	if deliveryErr != nil {
		status = "failed"
		m := deliveryErr.Error()
		if len(m) > 500 {
			m = m[:500]
		}
		msg = &m
	}
	return affected(s.pool.Exec(ctx, `UPDATE report_deliveries SET status = $3, error = $4, updated_at = now()
		WHERE tenant_id = $1 AND period = $2`, tenantID, period.Format("2006-01-02"), status, msg))
}

// ReportDeliveryFor returns the delivery state of one month (ErrNotFound if never attempted).
func (s *Store) ReportDeliveryFor(ctx context.Context, tenantID int64, period time.Time) (ReportDelivery, error) {
	var d ReportDelivery
	var p time.Time
	err := s.pool.QueryRow(ctx, `SELECT period, status, attempts, error, updated_at FROM report_deliveries
		WHERE tenant_id = $1 AND period = $2`, tenantID, period.Format("2006-01-02")).Scan(&p, &d.Status, &d.Attempts, &d.Error, &d.UpdatedAt)
	d.Period = p.Format("2006-01")
	return d, mapErr(err)
}

// OutageAlerts returns the alerts of the given kinds and tenants that were firing at some point between from and
// to (alerts that never left "pending" are not outages).
func (s *Store) OutageAlerts(ctx context.Context, tenants, kinds []string, from, to time.Time) ([]Alert, error) {
	return s.queryAlerts(ctx, `WHERE a.tenant = ANY($1) AND a.rule_kind = ANY($2) AND a.firing_at IS NOT NULL
		AND a.started_at < $4 AND (a.resolved_at IS NULL OR a.resolved_at > $3)
		ORDER BY a.started_at, a.id`, tenants, kinds, from, to)
}

// MaintenanceBetween returns the windows that overlap [from, to).
func (s *Store) MaintenanceBetween(ctx context.Context, from, to time.Time) ([]MaintenanceWindow, error) {
	return s.queryMaintenance(ctx, `WHERE m.starts_at < $2 AND m.ends_at > $1 ORDER BY m.starts_at, m.id`, from, to)
}
