// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

// IncidentTicket is the ticket a ticket channel opened for an incident.
type IncidentTicket struct {
	IncidentID int64  `json:"incidentId"`
	ChannelID  int64  `json:"channelId"`
	Channel    string `json:"channel"`
	// Target identifies the helpdesk the ticket lives on (notify.TicketTarget).
	Target string `json:"-"`
	// Ref is the reference sent with the ticket, to find it again.
	Ref string `json:"-"`
	// TicketID is "" while the ticket is being opened (or opening it failed).
	TicketID     string    `json:"-"`
	TicketNumber string    `json:"number"`
	ClaimedAt    time.Time `json:"-"`
	// Attempts to open the ticket after the first one.
	Attempts int        `json:"-"`
	OpenedAt *time.Time `json:"openedAt"`
	ClosedAt *time.Time `json:"closedAt"`
}

// TicketOp is a note or the all-clear waiting to be written to a ticket.
type TicketOp struct {
	Kind    string          `json:"kind"` // note | resolve
	Message json.RawMessage `json:"message"`
	// Attempts that failed so far.
	Attempts int `json:"attempts,omitempty"`
}

const incidentTicketCols = `t.incident_id, t.channel_id, c.name, t.target, t.ref, t.ticket_id, t.ticket_number, t.claimed_at,
	t.attempts, t.opened_at, t.closed_at`

func scanIncidentTicket(r rowScanner) (IncidentTicket, error) {
	var t IncidentTicket
	err := r.Scan(&t.IncidentID, &t.ChannelID, &t.Channel, &t.Target, &t.Ref, &t.TicketID, &t.TicketNumber, &t.ClaimedAt,
		&t.Attempts, &t.OpenedAt, &t.ClosedAt)
	return t, mapErr(err)
}

func (s *Store) queryIncidentTickets(ctx context.Context, where string, args ...any) ([]IncidentTicket, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+incidentTicketCols+` FROM incident_tickets t
		JOIN notification_channels c ON c.id = t.channel_id `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IncidentTicket{}
	for rows.Next() {
		t, err := scanIncidentTicket(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// IncidentTickets returns the tickets of the given incidents (also those still being opened).
func (s *Store) IncidentTickets(ctx context.Context, incidentIDs []int64) ([]IncidentTicket, error) {
	return s.queryIncidentTickets(ctx, `WHERE t.incident_id = ANY($1) ORDER BY t.incident_id, c.name`, incidentIDs)
}

// PendingIncidentTickets returns the opened tickets with notes or an all-clear due to be written.
func (s *Store) PendingIncidentTickets(ctx context.Context, now time.Time) ([]IncidentTicket, error) {
	return s.queryIncidentTickets(ctx, `WHERE t.ticket_id <> '' AND t.pending <> '[]'
		AND (t.pending_retry_at IS NULL OR t.pending_retry_at <= $1) ORDER BY t.incident_id, t.channel_id`, now)
}

// UnopenedIncidentTickets returns the claims of resolved incidents whose ticket was not opened (or its answer got
// lost) with an all-clear or notes waiting, claimed before staleBefore.
func (s *Store) UnopenedIncidentTickets(ctx context.Context, staleBefore time.Time) ([]IncidentTicket, error) {
	return s.queryIncidentTickets(ctx, `JOIN incidents i ON i.id = t.incident_id
		WHERE t.ticket_id = '' AND t.pending <> '[]' AND t.claimed_at < $1 AND i.resolved_at IS NOT NULL
		ORDER BY t.incident_id, t.channel_id`, staleBefore)
}

// DropIncidentTicket removes a claim with the reference ref whose ticket was never opened.
func (s *Store) DropIncidentTicket(ctx context.Context, incidentID, channelID int64, ref string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM incident_tickets WHERE incident_id = $1 AND channel_id = $2 AND ref = $3 AND ticket_id = ''`,
		incidentID, channelID, ref)
	return err
}

// ClaimIncidentTicket reserves opening the ticket of an incident on a channel whose helpdesk is target (ref: the
// reference for a new ticket). claimed: this caller is to open it – there is no ticket yet; or an earlier attempt
// did not open one and claimed it before staleBefore (retry: look for a ticket with t.Ref first, the answer may
// have been lost); or the ticket was opened on another helpdesk (the row starts anew). Otherwise it returns the
// existing row (TicketID "" while another instance is opening the ticket).
func (s *Store) ClaimIncidentTicket(ctx context.Context, incidentID, channelID int64, target, ref string, now, staleBefore time.Time) (claimed, retry bool, t IncidentTicket, err error) {
	var gotRef string
	var attempts int
	err = s.pool.QueryRow(ctx, `INSERT INTO incident_tickets (incident_id, channel_id, target, ref, claimed_at)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (incident_id, channel_id) DO UPDATE SET claimed_at = EXCLUDED.claimed_at,
			ref = CASE WHEN incident_tickets.target = EXCLUDED.target THEN incident_tickets.ref ELSE EXCLUDED.ref END,
			attempts = CASE WHEN incident_tickets.target = EXCLUDED.target THEN incident_tickets.attempts + 1 ELSE 0 END,
			pending = CASE WHEN incident_tickets.target = EXCLUDED.target THEN incident_tickets.pending ELSE '[]' END,
			pending_retry_at = NULL, target = EXCLUDED.target, ticket_id = '', ticket_number = '', opened_at = NULL,
			closed_at = NULL
		WHERE (incident_tickets.ticket_id = '' AND incident_tickets.claimed_at < $6) OR incident_tickets.target <> EXCLUDED.target
		RETURNING ref, attempts`, incidentID, channelID, target, ref, now, staleBefore).Scan(&gotRef, &attempts)
	if err == nil {
		return true, gotRef != ref, IncidentTicket{IncidentID: incidentID, ChannelID: channelID, Target: target, Ref: gotRef,
			ClaimedAt: now, Attempts: attempts}, nil
	}
	if !errors.Is(mapErr(err), ErrNotFound) {
		return false, false, IncidentTicket{}, err
	}
	list, err := s.queryIncidentTickets(ctx, `WHERE t.incident_id = $1 AND t.channel_id = $2`, incidentID, channelID)
	if err != nil || len(list) == 0 {
		return false, false, IncidentTicket{}, err
	}
	return false, false, list[0], nil
}

// SetIncidentTicket stores the ticket opened for the claim with the reference ref; false if the row started anew
// meanwhile (the channel was pointed to another helpdesk).
func (s *Store) SetIncidentTicket(ctx context.Context, incidentID, channelID int64, ref, ticketID, number string, at time.Time) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE incident_tickets SET ticket_id = $4, ticket_number = $5, opened_at = $6
		WHERE incident_id = $1 AND channel_id = $2 AND ref = $3 AND ticket_id = ''`, incidentID, channelID, ref, ticketID, number, at)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// EnqueueTicketOps appends notes or the all-clear to the ticket of an incident on the helpdesk target – also while
// the ticket is still being opened; false if there is no such ticket (none was claimed, or it lives elsewhere).
func (s *Store) EnqueueTicketOps(ctx context.Context, incidentID, channelID int64, target string, ops []TicketOp) (bool, error) {
	b, err := json.Marshal(ops)
	if err != nil {
		return false, err
	}
	tag, err := s.pool.Exec(ctx, `UPDATE incident_tickets SET pending = pending || $4::jsonb
		WHERE incident_id = $1 AND channel_id = $2 AND target = $3`, incidentID, channelID, target, string(b))
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// TakeTicketOps takes the due notes and all-clear of an opened ticket on the helpdesk target (ok false: nothing to
// do). Taking is exclusive, so several instances never write the same note twice; what fails goes back with
// ReturnTicketOps.
func (s *Store) TakeTicketOps(ctx context.Context, incidentID, channelID int64, target string, now time.Time) (t IncidentTicket, ops []TicketOp, ok bool, err error) {
	t = IncidentTicket{IncidentID: incidentID, ChannelID: channelID, Target: target}
	var raw []byte
	err = s.pool.QueryRow(ctx, `WITH old AS (
			SELECT incident_id, channel_id, pending FROM incident_tickets
			WHERE incident_id = $1 AND channel_id = $2 AND target = $3 AND ticket_id <> '' AND pending <> '[]'
				AND (pending_retry_at IS NULL OR pending_retry_at <= $4)
			FOR UPDATE)
		UPDATE incident_tickets n SET pending = '[]', pending_retry_at = NULL FROM old
		WHERE n.incident_id = old.incident_id AND n.channel_id = old.channel_id
		RETURNING old.pending, n.ref, n.ticket_id, n.ticket_number, n.closed_at`, incidentID, channelID, target, now).
		Scan(&raw, &t.Ref, &t.TicketID, &t.TicketNumber, &t.ClosedAt)
	if errors.Is(mapErr(err), ErrNotFound) {
		return t, nil, false, nil
	}
	if err != nil {
		return t, nil, false, err
	}
	if err := json.Unmarshal(raw, &ops); err != nil {
		return t, nil, false, err
	}
	return t, ops, len(ops) > 0, nil
}

// ReturnTicketOps puts notes that could not be written back in front of the queue, to be tried again at retryAt.
func (s *Store) ReturnTicketOps(ctx context.Context, incidentID, channelID int64, ref string, ops []TicketOp, retryAt time.Time) error {
	b, err := json.Marshal(ops)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `UPDATE incident_tickets SET pending = $4::jsonb || pending, pending_retry_at = $5
		WHERE incident_id = $1 AND channel_id = $2 AND ref = $3`, incidentID, channelID, ref, string(b), retryAt)
	return err
}

// SetIncidentTicketClosed records that the ticket with the reference ref was closed (true) or reopened (false).
func (s *Store) SetIncidentTicketClosed(ctx context.Context, incidentID, channelID int64, ref string, closed bool, at time.Time) error {
	var closedAt *time.Time
	if closed {
		closedAt = &at
	}
	_, err := s.pool.Exec(ctx, `UPDATE incident_tickets SET closed_at = $4 WHERE incident_id = $1 AND channel_id = $2 AND ref = $3`,
		incidentID, channelID, ref, closedAt)
	return err
}
