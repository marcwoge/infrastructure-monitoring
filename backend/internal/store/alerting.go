// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package store

import (
	"context"
	"encoding/json"
	"time"
)

// ---------- host registry ----------

type HostRecord struct {
	ID        int64     `json:"id"`
	Tenant    string    `json:"tenant"`
	Host      string    `json:"host"`
	Site      string    `json:"site"`
	OS        string    `json:"os"`
	FirstSeen time.Time `json:"firstSeen"`
	LastSeen  time.Time `json:"lastSeen"`
	// ParentTenant/ParentHost: the system this one depends on, set by an administrator ("" = none).
	ParentTenant string `json:"parentTenant,omitempty"`
	ParentHost   string `json:"parentHost,omitempty"`
}

const hostCols = `id, tenant, host, site, os, first_seen, last_seen, coalesce(parent_tenant, ''), coalesce(parent_host, '')`

func scanHost(r rowScanner) (HostRecord, error) {
	var h HostRecord
	err := r.Scan(&h.ID, &h.Tenant, &h.Host, &h.Site, &h.OS, &h.FirstSeen, &h.LastSeen, &h.ParentTenant, &h.ParentHost)
	return h, err
}

// SetHostParent sets (or with an empty host clears) the system a host depends on.
func (s *Store) SetHostParent(ctx context.Context, id int64, parentTenant, parentHost string) error {
	var pt, ph *string
	if parentHost != "" {
		pt, ph = &parentTenant, &parentHost
	}
	return affected(s.pool.Exec(ctx, `UPDATE hosts SET parent_tenant = $2, parent_host = $3 WHERE id = $1`, id, pt, ph))
}

// UpsertHost records a sighting; last_seen only moves forward.
func (s *Store) UpsertHost(ctx context.Context, h HostRecord) error {
	// a removed system only comes back with data newer than its removal
	_, err := s.pool.Exec(ctx, `
		INSERT INTO hosts (tenant, host, site, os, last_seen)
		SELECT $1, $2, $3, $4, $5
		WHERE NOT EXISTS (SELECT 1 FROM removed_hosts r WHERE r.tenant = $1 AND r.host = $2 AND r.removed_at >= $5)
		ON CONFLICT (tenant, host) DO UPDATE SET
			site = EXCLUDED.site, os = EXCLUDED.os,
			last_seen = GREATEST(hosts.last_seen, EXCLUDED.last_seen)`,
		h.Tenant, h.Host, h.Site, h.OS, h.LastSeen)
	return err
}

func (s *Store) ListHosts(ctx context.Context) ([]HostRecord, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+hostCols+` FROM hosts ORDER BY tenant, site, host`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []HostRecord{}
	for rows.Next() {
		h, err := scanHost(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func (s *Store) HostByID(ctx context.Context, id int64) (HostRecord, error) {
	h, err := scanHost(s.pool.QueryRow(ctx, `SELECT `+hostCols+` FROM hosts WHERE id = $1`, id))
	return h, mapErr(err)
}

// DeleteHost removes a decommissioned system and resolves its open alerts.
func (s *Store) DeleteHost(ctx context.Context, id int64) (HostRecord, error) {
	var h HostRecord
	err := s.pool.QueryRow(ctx, `DELETE FROM hosts WHERE id = $1 RETURNING id, tenant, host, site, os, first_seen, last_seen`, id).
		Scan(&h.ID, &h.Tenant, &h.Host, &h.Site, &h.OS, &h.FirstSeen, &h.LastSeen)
	if err != nil {
		return h, mapErr(err)
	}
	if _, err = s.pool.Exec(ctx, `UPDATE alerts SET status = 'resolved', resolved_at = now()
		WHERE status <> 'resolved' AND tenant = $1 AND host = $2`, h.Tenant, h.Host); err != nil {
		return h, err
	}
	// the registry is rebuilt from the metrics of the last 24 hours: remember the removal for longer
	_, err = s.pool.Exec(ctx, `
		WITH old AS (DELETE FROM removed_hosts WHERE removed_at < now() - interval '2 days')
		INSERT INTO removed_hosts (tenant, host) VALUES ($1, $2)
		ON CONFLICT (tenant, host) DO UPDATE SET removed_at = now()`, h.Tenant, h.Host)
	return h, err
}

// ---------- notification channels ----------

type Channel struct {
	ID           int64           `json:"id"`
	Name         string          `json:"name"`
	Type         string          `json:"type"`
	Config       json.RawMessage `json:"config"`
	Secret       []byte          `json:"-"`
	HasSecret    bool            `json:"hasSecret"`
	Enabled      bool            `json:"enabled"`
	MinSeverity  string          `json:"minSeverity"`
	TenantID     *int64          `json:"tenantId"`
	TenantSlug   *string         `json:"tenantSlug"`
	Locale       string          `json:"locale"`
	SendResolved bool            `json:"sendResolved"`
	// EscalateAfterMinutes > 0: only alerts still firing and unacknowledged after that many minutes.
	EscalateAfterMinutes int `json:"escalateAfterMinutes"`
	// Schedule limits when the channel is notified (on-call hours); nil = always.
	Schedule *Schedule `json:"schedule"`
	// Digest: a daily summary of the open alerts (see alerting.Settings.DigestTime).
	Digest        bool       `json:"digest"`
	DigestSentOn  *time.Time `json:"-"`
	LastSuccessAt *time.Time `json:"lastSuccessAt"`
	LastError     *string    `json:"lastError"`
	LastErrorAt   *time.Time `json:"lastErrorAt"`
}

const channelCols = `c.id, c.name, c.type, c.config, c.secret, c.enabled, c.min_severity, c.tenant_id, t.slug,
	c.locale, c.send_resolved, c.escalate_after_minutes, c.schedule, c.digest, c.digest_sent_on, c.last_success_at, c.last_error,
	c.last_error_at`

func scanChannel(r rowScanner) (Channel, error) {
	var c Channel
	err := r.Scan(&c.ID, &c.Name, &c.Type, &c.Config, &c.Secret, &c.Enabled, &c.MinSeverity, &c.TenantID, &c.TenantSlug,
		&c.Locale, &c.SendResolved, &c.EscalateAfterMinutes, &c.Schedule, &c.Digest, &c.DigestSentOn, &c.LastSuccessAt, &c.LastError,
		&c.LastErrorAt)
	c.HasSecret = len(c.Secret) > 0
	return c, mapErr(err)
}

func (s *Store) ListChannels(ctx context.Context) ([]Channel, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+channelCols+` FROM notification_channels c
		LEFT JOIN tenants t ON t.id = c.tenant_id ORDER BY c.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Channel{}
	for rows.Next() {
		c, err := scanChannel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) Channel(ctx context.Context, id int64) (Channel, error) {
	return scanChannel(s.pool.QueryRow(ctx, `SELECT `+channelCols+` FROM notification_channels c
		LEFT JOIN tenants t ON t.id = c.tenant_id WHERE c.id = $1`, id))
}

type ChannelInput struct {
	Name                 string
	Type                 string
	Config               json.RawMessage
	Secret               []byte // encrypted; nil keeps the stored secret on update
	Enabled              bool
	MinSeverity          string
	TenantID             *int64
	Locale               string
	SendResolved         bool
	EscalateAfterMinutes int
	Schedule             *Schedule
	Digest               bool
	// SealSecret seals the secret for the row ID; it replaces Secret.
	SealSecret SealFunc
}

func (s *Store) CreateChannel(ctx context.Context, in ChannelInput) (int64, error) {
	id, err := s.newID(ctx, TableChannels)
	if err != nil {
		return 0, err
	}
	secret, err := sealWith(in.SealSecret, id, in.Secret)
	if err != nil {
		return 0, err
	}
	_, err = s.pool.Exec(ctx, `
		INSERT INTO notification_channels (id, name, type, config, secret, enabled, min_severity, tenant_id, locale, send_resolved,
			escalate_after_minutes, schedule, digest)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
		id, in.Name, in.Type, in.Config, secret, in.Enabled, in.MinSeverity, in.TenantID, in.Locale, in.SendResolved,
		in.EscalateAfterMinutes, in.Schedule, in.Digest)
	return id, mapErr(err)
}

func (s *Store) UpdateChannel(ctx context.Context, id int64, in ChannelInput) error {
	secret, err := sealWith(in.SealSecret, id, in.Secret)
	if err != nil {
		return err
	}
	return affected(s.pool.Exec(ctx, `
		UPDATE notification_channels SET name = $2, config = $3, secret = COALESCE($4, secret), enabled = $5,
			min_severity = $6, tenant_id = $7, locale = $8, send_resolved = $9, escalate_after_minutes = $10, schedule = $11,
			digest = $12, updated_at = now()
		WHERE id = $1`,
		id, in.Name, in.Config, secret, in.Enabled, in.MinSeverity, in.TenantID, in.Locale, in.SendResolved,
		in.EscalateAfterMinutes, in.Schedule, in.Digest))
}

// MarkDigestSent stores the local date of a channel's last daily summary; false if it was already sent that day
// (several cores or a repeated cycle must not send it twice).
func (s *Store) MarkDigestSent(ctx context.Context, id int64, day time.Time) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE notification_channels SET digest_sent_on = $2
		WHERE id = $1 AND (digest_sent_on IS NULL OR digest_sent_on < $2)`, id, day.Format("2006-01-02"))
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (s *Store) DeleteChannel(ctx context.Context, id int64) error {
	return affected(s.pool.Exec(ctx, `DELETE FROM notification_channels WHERE id = $1`, id))
}

// RecordDelivery stores the outcome of the last delivery attempt.
func (s *Store) RecordDelivery(ctx context.Context, id int64, deliveryErr error) error {
	if deliveryErr == nil {
		_, err := s.pool.Exec(ctx, `UPDATE notification_channels SET last_success_at = now(), last_error = NULL WHERE id = $1`, id)
		return err
	}
	msg := deliveryErr.Error()
	if len(msg) > 500 {
		msg = msg[:500]
	}
	_, err := s.pool.Exec(ctx, `UPDATE notification_channels SET last_error = $2, last_error_at = now() WHERE id = $1`, id, msg)
	return err
}

// ---------- rules ----------

type Rule struct {
	Kind       string    `json:"kind"`
	Enabled    bool      `json:"enabled"`
	Severity   string    `json:"severity"`
	Threshold  float64   `json:"threshold"`
	ForSeconds int       `json:"forSeconds"`
	UpdatedAt  time.Time `json:"updatedAt"`
}

func (s *Store) ListRules(ctx context.Context) ([]Rule, error) {
	rows, err := s.pool.Query(ctx, `SELECT kind, enabled, severity, threshold, for_seconds, updated_at FROM alert_rules ORDER BY kind`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Rule{}
	for rows.Next() {
		var r Rule
		if err := rows.Scan(&r.Kind, &r.Enabled, &r.Severity, &r.Threshold, &r.ForSeconds, &r.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) UpdateRule(ctx context.Context, r Rule) error {
	return affected(s.pool.Exec(ctx, `
		UPDATE alert_rules SET enabled = $2, severity = $3, threshold = $4, for_seconds = $5, updated_at = now() WHERE kind = $1`,
		r.Kind, r.Enabled, r.Severity, r.Threshold, r.ForSeconds))
}

// ---------- alerts ----------

type Alert struct {
	ID             int64      `json:"id"`
	Fingerprint    string     `json:"-"`
	RuleKind       string     `json:"ruleKind"`
	Severity       string     `json:"severity"`
	Status         string     `json:"status"`
	Tenant         string     `json:"tenant"`
	Site           string     `json:"site"`
	Host           string     `json:"host"`
	Subject        string     `json:"subject"`
	Value          *float64   `json:"value"`
	Threshold      *float64   `json:"threshold"`
	StartedAt      time.Time  `json:"startedAt"`
	FiringAt       *time.Time `json:"firingAt"`
	ResolvedAt     *time.Time `json:"resolvedAt"`
	LastSeenAt     time.Time  `json:"lastSeenAt"`
	LastNotifiedAt *time.Time `json:"lastNotifiedAt"`
	AckedBy        *string    `json:"ackedBy"`
	AckedAt        *time.Time `json:"ackedAt"`
	// Details are extra lines for notifications, e.g. matching log lines of a log rule.
	Details string `json:"details,omitempty"`
	// CausedBy is "tenant/host" of the failed system this alert follows from (a follow-on fault, not notified).
	CausedBy *string `json:"causedBy,omitempty"`
	// Baseline is the usual value at this time (baseline rules only).
	Baseline *float64 `json:"baseline,omitempty"`
	// IncidentID groups alerts of the same incident (see incidents.go).
	IncidentID *int64 `json:"incidentId,omitempty"`
}

const alertCols = `a.id, a.fingerprint, a.rule_kind, a.severity, a.status, a.tenant, a.site, a.host, a.subject,
	a.value, a.threshold, a.started_at, a.firing_at, a.resolved_at, a.last_seen_at, a.last_notified_at, u.username, a.acked_at, a.details,
	a.caused_by, a.baseline, a.incident_id`

func scanAlert(r rowScanner) (Alert, error) {
	var a Alert
	err := r.Scan(&a.ID, &a.Fingerprint, &a.RuleKind, &a.Severity, &a.Status, &a.Tenant, &a.Site, &a.Host, &a.Subject,
		&a.Value, &a.Threshold, &a.StartedAt, &a.FiringAt, &a.ResolvedAt, &a.LastSeenAt, &a.LastNotifiedAt, &a.AckedBy, &a.AckedAt, &a.Details,
		&a.CausedBy, &a.Baseline, &a.IncidentID)
	return a, mapErr(err)
}

func (s *Store) queryAlerts(ctx context.Context, where string, args ...any) ([]Alert, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+alertCols+` FROM alerts a LEFT JOIN users u ON u.id = a.acked_by `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Alert{}
	for rows.Next() {
		a, err := scanAlert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// OpenAlerts returns pending and firing alerts.
func (s *Store) OpenAlerts(ctx context.Context) ([]Alert, error) {
	return s.queryAlerts(ctx, `WHERE a.status <> 'resolved' ORDER BY a.started_at DESC`)
}

func (s *Store) ResolvedAlerts(ctx context.Context, limit int) ([]Alert, error) {
	return s.queryAlerts(ctx, `WHERE a.status = 'resolved' ORDER BY a.resolved_at DESC LIMIT $1`, limit)
}

func (s *Store) AlertByID(ctx context.Context, id int64) (Alert, error) {
	list, err := s.queryAlerts(ctx, `WHERE a.id = $1`, id)
	if err != nil {
		return Alert{}, err
	}
	if len(list) == 0 {
		return Alert{}, ErrNotFound
	}
	return list[0], nil
}

func (s *Store) InsertAlert(ctx context.Context, a Alert) (int64, error) {
	var id int64
	err := s.pool.QueryRow(ctx, `
		INSERT INTO alerts (fingerprint, rule_kind, severity, status, tenant, site, host, subject, value, threshold,
			started_at, firing_at, last_seen_at, details, baseline)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $11, $13, $14) RETURNING id`,
		a.Fingerprint, a.RuleKind, a.Severity, a.Status, a.Tenant, a.Site, a.Host, a.Subject, a.Value, a.Threshold,
		a.StartedAt, a.FiringAt, a.Details, a.Baseline).Scan(&id)
	return id, mapErr(err)
}

// UpdateAlertSeen records that an alert's condition still holds and refreshes its current value, usual value
// (baseline rules) and details; severity follows the rule, so changing a rule's severity also changes its open alerts.
func (s *Store) UpdateAlertSeen(ctx context.Context, id int64, value, baseline *float64, details, severity string, at time.Time) error {
	return affected(s.pool.Exec(ctx, `UPDATE alerts SET value = $2, last_seen_at = $3, details = $4, severity = $5, baseline = $6 WHERE id = $1`,
		id, value, at, details, severity, baseline))
}

// SetAlertCause marks an alert as a follow-on fault of cause ("tenant/host") or, with nil, as a fault of its own.
func (s *Store) SetAlertCause(ctx context.Context, id int64, cause *string) error {
	_, err := s.pool.Exec(ctx, `UPDATE alerts SET caused_by = $2 WHERE id = $1`, id, cause)
	return err
}

func (s *Store) SetAlertFiring(ctx context.Context, id int64, at time.Time) error {
	return affected(s.pool.Exec(ctx, `UPDATE alerts SET status = 'firing', firing_at = $2 WHERE id = $1 AND status = 'pending'`, id, at))
}

func (s *Store) ResolveAlert(ctx context.Context, id int64, at time.Time) error {
	return affected(s.pool.Exec(ctx, `UPDATE alerts SET status = 'resolved', resolved_at = $2 WHERE id = $1 AND status <> 'resolved'`, id, at))
}

// DeleteAlert removes a pending alert that never fired.
func (s *Store) DeleteAlert(ctx context.Context, id int64) error {
	return affected(s.pool.Exec(ctx, `DELETE FROM alerts WHERE id = $1 AND status = 'pending'`, id))
}

func (s *Store) MarkAlertNotified(ctx context.Context, id int64, at time.Time) error {
	return affected(s.pool.Exec(ctx, `UPDATE alerts SET last_notified_at = $2 WHERE id = $1`, id, at))
}

func (s *Store) AckAlert(ctx context.Context, id, userID int64) error {
	return affected(s.pool.Exec(ctx, `UPDATE alerts SET acked_by = $2, acked_at = now() WHERE id = $1 AND status = 'firing' AND acked_at IS NULL`, id, userID))
}

// ---------- per-channel notification log ----------

// AlertNotification records when a channel was notified about an alert.
type AlertNotification struct {
	AlertID   int64     `json:"-"`
	ChannelID int64     `json:"channelId"`
	Channel   string    `json:"channel"`
	First     time.Time `json:"first"`
	Last      time.Time `json:"last"`
	// ResolvedAt: when the channel was told (or decided not to be told) that the alert is resolved.
	ResolvedAt *time.Time `json:"-"`
}

// AlertNotifications returns the notification log of the given alerts (all open alerts when ids is nil), keyed by
// alert id.
func (s *Store) AlertNotifications(ctx context.Context, ids []int64) (map[int64][]AlertNotification, error) {
	q := `SELECT n.alert_id, n.channel_id, c.name, n.first_notified_at, n.last_notified_at, n.resolved_at
		FROM alert_notifications n JOIN notification_channels c ON c.id = n.channel_id`
	var args []any
	if ids != nil {
		q += ` WHERE n.alert_id = ANY($1)`
		args = append(args, ids)
	}
	rows, err := s.pool.Query(ctx, q+` ORDER BY n.first_notified_at, c.name`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][]AlertNotification{}
	for rows.Next() {
		var n AlertNotification
		if err := rows.Scan(&n.AlertID, &n.ChannelID, &n.Channel, &n.First, &n.Last, &n.ResolvedAt); err != nil {
			return nil, err
		}
		out[n.AlertID] = append(out[n.AlertID], n)
	}
	return out, rows.Err()
}

// RecordAlertNotification notes that a channel was notified about an alert at t.
func (s *Store) RecordAlertNotification(ctx context.Context, alertID, channelID int64, t time.Time) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO alert_notifications (alert_id, channel_id, first_notified_at, last_notified_at)
		VALUES ($1, $2, $3, $3)
		ON CONFLICT (alert_id, channel_id) DO UPDATE SET last_notified_at = EXCLUDED.last_notified_at`, alertID, channelID, t)
	return err
}
