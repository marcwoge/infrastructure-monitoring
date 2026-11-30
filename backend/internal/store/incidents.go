// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package store

import (
	"context"
	"time"
)

// Incident groups firing alerts with the same cause: alerts of one system (or of one site, when several systems
// fail at once) that start within a short window, and follow-on faults of a failed system.
type Incident struct {
	ID     int64  `json:"id"`
	Tenant string `json:"tenant"`
	Site   string `json:"site"`
	// Host is "" once alerts of several systems belong to the incident.
	Host        string     `json:"host"`
	StartedAt   time.Time  `json:"startedAt"`
	LastAlertAt time.Time  `json:"lastAlertAt"`
	ResolvedAt  *time.Time `json:"resolvedAt"`
	// PublicMessage is shown to customers (portal) and on public status pages ("" = a neutral standard text).
	PublicMessage   string     `json:"publicMessage"`
	PublicMessageAt *time.Time `json:"publicMessageAt"`
}

const incidentCols = `id, tenant, site, host, started_at, last_alert_at, resolved_at, public_message, public_message_at`

// OpenIncidents returns the incidents not resolved yet, oldest first.
func (s *Store) OpenIncidents(ctx context.Context) ([]Incident, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+incidentCols+` FROM incidents WHERE resolved_at IS NULL ORDER BY started_at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Incident{}
	for rows.Next() {
		var i Incident
		if err := rows.Scan(&i.ID, &i.Tenant, &i.Site, &i.Host, &i.StartedAt, &i.LastAlertAt, &i.ResolvedAt, &i.PublicMessage, &i.PublicMessageAt); err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

// CreateIncident opens an incident for an alert and assigns the alert to it. If another instance assigned the
// alert meanwhile, nothing is created and 0 is returned.
func (s *Store) CreateIncident(ctx context.Context, alertID int64, in Incident) (int64, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var id int64
	if err := tx.QueryRow(ctx, `INSERT INTO incidents (tenant, site, host, started_at, last_alert_at) VALUES ($1, $2, $3, $4, $4)
		RETURNING id`, in.Tenant, in.Site, in.Host, in.StartedAt).Scan(&id); err != nil {
		return 0, err
	}
	tag, err := tx.Exec(ctx, `UPDATE alerts SET incident_id = $2 WHERE id = $1 AND incident_id IS NULL`, alertID, id)
	if err != nil {
		return 0, err
	}
	if tag.RowsAffected() == 0 {
		return 0, nil
	}
	return id, tx.Commit(ctx)
}

// JoinIncident assigns an alert to an open incident. An alert of another system turns the incident into one of
// its site (host ""); the window for further alerts starts again at "at". ErrNotFound: the incident was resolved
// meanwhile (e.g. by another instance) – the alert needs an incident of its own.
func (s *Store) JoinIncident(ctx context.Context, alertID, incidentID int64, host string, at time.Time) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// locks the incident row: ResolveIncident cannot close it until this alert has joined
	tag, err := tx.Exec(ctx, `UPDATE incidents SET last_alert_at = GREATEST(last_alert_at, $3),
		host = CASE WHEN lower(host) = lower($2) THEN host ELSE '' END WHERE id = $1 AND resolved_at IS NULL`, incidentID, host, at)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	if tag, err = tx.Exec(ctx, `UPDATE alerts SET incident_id = $2 WHERE id = $1 AND incident_id IS NULL`, alertID, incidentID); err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return nil // assigned by another instance
	}
	return tx.Commit(ctx)
}

// IncidentAlerts returns all alerts (also resolved ones) of the given incidents, keyed by incident id, oldest first.
func (s *Store) IncidentAlerts(ctx context.Context, ids []int64) (map[int64][]Alert, error) {
	list, err := s.queryAlerts(ctx, `WHERE a.incident_id = ANY($1) ORDER BY coalesce(a.firing_at, a.started_at), a.id`, ids)
	if err != nil {
		return nil, err
	}
	out := map[int64][]Alert{}
	for _, a := range list {
		out[*a.IncidentID] = append(out[*a.IncidentID], a)
	}
	return out, nil
}

// ResolveIncident closes an incident whose alerts are all resolved; false if it was closed already (e.g. by another
// instance) or an alert of it is (again) open.
func (s *Store) ResolveIncident(ctx context.Context, id int64, at time.Time) (bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// lock first (JoinIncident holds the same lock until its alert has joined), then look at the alerts in a
	// statement of its own, so an alert that joined meanwhile is seen
	tag, err := tx.Exec(ctx, `SELECT 1 FROM incidents WHERE id = $1 AND resolved_at IS NULL FOR UPDATE`, id)
	if err != nil || tag.RowsAffected() == 0 {
		return false, err
	}
	var open bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM alerts WHERE incident_id = $1 AND status <> 'resolved')`, id).Scan(&open); err != nil || open {
		return false, err
	}
	if _, err := tx.Exec(ctx, `UPDATE incidents SET resolved_at = $2 WHERE id = $1`, id, at); err != nil {
		return false, err
	}
	return true, tx.Commit(ctx)
}

// AckIncident acknowledges every firing, unacknowledged alert of an incident and returns how many.
func (s *Store) AckIncident(ctx context.Context, id, userID int64) (int64, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE alerts SET acked_by = $2, acked_at = now()
		WHERE incident_id = $1 AND status = 'firing' AND acked_at IS NULL`, id, userID)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// IncidentsAwaitingAllClear returns the incidents with a resolved alert that a channel was notified about but not
// told yet that it is resolved.
func (s *Store) IncidentsAwaitingAllClear(ctx context.Context) ([]int64, error) {
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT a.incident_id FROM alerts a JOIN alert_notifications n ON n.alert_id = a.id
		WHERE a.status = 'resolved' AND a.incident_id IS NOT NULL AND n.resolved_at IS NULL ORDER BY 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []int64{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ClaimResolvedNotice marks that a channel is told (or will not be told) that the given alerts are resolved and
// returns the alerts it claimed – those not claimed by an earlier cycle or another instance.
func (s *Store) ClaimResolvedNotice(ctx context.Context, channelID int64, alertIDs []int64, at time.Time) ([]int64, error) {
	rows, err := s.pool.Query(ctx, `UPDATE alert_notifications SET resolved_at = $3
		WHERE channel_id = $1 AND alert_id = ANY($2) AND resolved_at IS NULL RETURNING alert_id`, channelID, alertIDs, at)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []int64{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// IncidentByID returns one incident (resolved or not).
func (s *Store) IncidentByID(ctx context.Context, id int64) (Incident, error) {
	var i Incident
	err := s.pool.QueryRow(ctx, `SELECT `+incidentCols+` FROM incidents WHERE id = $1`, id).Scan(
		&i.ID, &i.Tenant, &i.Site, &i.Host, &i.StartedAt, &i.LastAlertAt, &i.ResolvedAt, &i.PublicMessage, &i.PublicMessageAt)
	return i, mapErr(err)
}

// SetIncidentPublicMessage sets the message for customers and status pages ("" removes it).
func (s *Store) SetIncidentPublicMessage(ctx context.Context, id int64, msg string) error {
	return affected(s.pool.Exec(ctx, `
		UPDATE incidents SET public_message = $2, public_message_at = CASE WHEN $2 = '' THEN NULL ELSE now() END
		WHERE id = $1`, id, msg))
}
