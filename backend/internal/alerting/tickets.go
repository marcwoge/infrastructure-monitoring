// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package alerting

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"ironwatch/internal/notify"
	"ironwatch/internal/store"
)

// Ticket channels (notify.TypeTicket) open one ticket per incident in a helpdesk. The first message about the
// incident opens the ticket, later messages (alerts joining, reminders) become notes, the all-clear closes the
// ticket or adds a note (TicketConfig.OnResolve). Tickets need incidents: with incidents switched off, ticket
// channels get nothing.
//
// Several instances: the ticket of an incident is claimed in the store before the helpdesk is asked
// (ClaimIncidentTicket), so only one instance opens it. If the helpdesk does not answer, the claim stays and the
// ticket is opened again once it is older than ticketRetryAfter.

// ticketRetryAfter is how long a failed (or interrupted) attempt to open a ticket blocks the next one.
const ticketRetryAfter = 5 * time.Minute

// ticketTimeout bounds one ticket operation (GLPI needs up to four requests).
const ticketTimeout = 60 * time.Second

// ticketer builds the helpdesk client of a ticket channel (decrypting its secret).
func (n *Notifier) ticketer(ch store.Channel) (notify.Ticketer, notify.TicketConfig, error) {
	var secret json.RawMessage
	if len(ch.Secret) > 0 {
		if err := n.vault.OpenRow(store.TableChannels, ch.ID, ch.Secret, &secret); err != nil {
			return nil, notify.TicketConfig{}, err
		}
	}
	return notify.BuildTicketer(ch.Config, secret, n.opts)
}

// ticketOp runs one operation against the helpdesk of a channel and records its outcome like a delivery.
func (n *Notifier) ticketOp(ctx context.Context, ch store.Channel, op func(context.Context, notify.Ticketer, notify.TicketConfig) error) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), ticketTimeout)
	defer cancel()
	t, cfg, err := n.ticketer(ch)
	if err == nil {
		err = op(ctx, t, cfg)
	}
	if err != nil {
		n.log.Warn("ticket failed", "channel", ch.Name, "err", err)
	}
	if rerr := n.st.RecordDelivery(ctx, ch.ID, err); rerr != nil {
		n.log.Warn("record delivery failed", "err", rerr)
	}
	return err
}

func (n *Notifier) incidentTickets(ctx context.Context, incidentID int64) (map[int64]store.IncidentTicket, error) {
	list, err := n.st.IncidentTickets(ctx, []int64{incidentID})
	if err != nil {
		return nil, err
	}
	out := map[int64]store.IncidentTicket{}
	for _, t := range list {
		out[t.ChannelID] = t
	}
	return out, nil
}

// ticketOpening renders the text of a new ticket: every open alert of the incident the channel is concerned with
// (alerts in the order of members), as a fresh incident.
func (n *Notifier) ticketOpening(ch store.Channel, alerts, members []store.Alert, product, baseURL string, loc *time.Location, now time.Time) notify.Message {
	var list []store.Alert
	for _, a := range members {
		if slices.ContainsFunc(alerts, func(b store.Alert) bool { return b.ID == a.ID }) {
			list = append(list, a)
		}
	}
	if len(list) == 1 {
		return Render(ch.Locale, list[0], notify.StatusFiring, product, baseURL, loc, now)
	}
	return RenderIncident(ch.Locale, list, nil, visibleTo(ch, members), nil, product, baseURL, loc, now)
}

// ticketRetry decides whether a ticket channel that has nothing due is to try again to open the ticket of the
// incident: it was told about the incident, an open alert still concerns it, and no ticket was opened (no claim, or
// the claim of the failed attempt expired). It returns the open alerts for the ticket.
func ticketRetry(ch store.Channel, members []store.Alert, logs map[int64][]store.AlertNotification, tickets map[int64]store.IncidentTicket, now time.Time) ([]store.Alert, bool) {
	if !ch.Enabled {
		return nil, false
	}
	if t, ok := tickets[ch.ID]; ok && (t.TicketID != "" || now.Sub(t.ClaimedAt) < ticketRetryAfter) {
		return nil, false
	}
	told := false
	var open []store.Alert
	for _, a := range members {
		if slices.ContainsFunc(logs[a.ID], func(l store.AlertNotification) bool { return l.ChannelID == ch.ID }) {
			told = true
		}
		if a.Status != "resolved" && matches(ch, a, notify.StatusFiring) {
			open = append(open, a)
		}
	}
	return open, told && len(open) > 0
}

// ticketIncident opens the ticket of an incident on a channel (opening: its text), or adds note to the ticket
// opened before (a closed ticket is reopened). note nil: only open a missing ticket. Nothing happens while another
// instance is opening the ticket or a failed attempt blocks the next one.
func (n *Notifier) ticketIncident(ctx context.Context, ch store.Channel, incidentID int64, opening notify.Message, note *notify.Message) {
	now := n.now()
	claimed, t, err := n.st.ClaimIncidentTicket(ctx, incidentID, ch.ID, now, now.Add(-ticketRetryAfter))
	if err != nil {
		n.log.Warn("claim ticket failed", "channel", ch.Name, "incident", incidentID, "err", err)
		return
	}
	switch {
	case claimed:
		_ = n.ticketOp(ctx, ch, func(ctx context.Context, tk notify.Ticketer, _ notify.TicketConfig) error {
			ref, err := tk.Open(ctx, opening)
			if err != nil {
				return err // the claim stays: the next attempt after ticketRetryAfter
			}
			n.log.Info("ticket opened", "channel", ch.Name, "incident", incidentID, "ticket", ref.Number)
			return n.st.SetIncidentTicket(ctx, incidentID, ch.ID, ref.ID, ref.Number, now)
		})
	case t.TicketID != "" && note != nil:
		reopen := false
		if t.ClosedAt != nil {
			// only one instance reopens
			if reopen, err = n.st.SetIncidentTicketClosed(ctx, incidentID, ch.ID, false, now); err != nil {
				n.log.Warn("reopen ticket failed", "channel", ch.Name, "incident", incidentID, "err", err)
			}
		}
		_ = n.ticketOp(ctx, ch, func(ctx context.Context, tk notify.Ticketer, _ notify.TicketConfig) error {
			return tk.Note(ctx, t.TicketID, *note, reopen)
		})
	}
}

// ticketResolved closes the ticket of a resolved incident or adds the all-clear as a note (TicketConfig.OnResolve).
func (n *Notifier) ticketResolved(ctx context.Context, ch store.Channel, incidentID int64, msg notify.Message) {
	tickets, err := n.incidentTickets(ctx, incidentID)
	if err != nil {
		n.log.Warn("load incident tickets failed", "incident", incidentID, "err", err)
		return
	}
	t, ok := tickets[ch.ID]
	if !ok || t.TicketID == "" || t.ClosedAt != nil {
		return // no ticket was opened (helpdesk unreachable), or it is closed already
	}
	_ = n.ticketOp(ctx, ch, func(ctx context.Context, tk notify.Ticketer, cfg notify.TicketConfig) error {
		switch cfg.OnResolve {
		case notify.OnResolveClose:
			if err := tk.Close(ctx, t.TicketID, msg); err != nil {
				return err
			}
			_, err := n.st.SetIncidentTicketClosed(ctx, incidentID, ch.ID, true, n.now())
			return err
		case notify.OnResolveNote:
			return tk.Note(ctx, t.TicketID, msg, false)
		}
		return nil
	})
}
