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
// ticket is opened again once it is older than ticketRetryAfter – after looking for the ticket of the earlier attempt
// by its reference, as only the answer may have been lost.
//
// Notes and the all-clear go through a queue at the ticket (store.TicketOp): queued while the ticket is still being
// opened (also by another instance), written right away otherwise, and taken exclusively, so none is lost or written
// twice. What the helpdesk refuses is tried again after ticketRetryAfter (FlushTickets, every cycle).
//
// A ticket belongs to the helpdesk it was opened on (notify.TicketTarget): once the channel points to another one,
// the old ticket ID is not used again; an incident still open gets a new ticket there.

// ticketRetryAfter is how long a failed (or interrupted) attempt to open a ticket or write to it blocks the next one.
const ticketRetryAfter = 5 * time.Minute

// ticketMaxAttempts bounds the retries of a note or all-clear the helpdesk refuses, and the lookups of a ticket of a
// resolved incident whose answer got lost (about an hour with ticketRetryAfter).
const ticketMaxAttempts = 12

// ticketTimeout bounds one ticket operation (GLPI needs up to four requests).
const ticketTimeout = 60 * time.Second

// Kinds of queued ticket operations
const (
	ticketNote    = "note"
	ticketResolve = "resolve"
)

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

// ticketRetry decides whether a ticket channel that has nothing due is to (try again to) open the ticket of the
// incident: it was told about the incident, an open alert still concerns it, and it has no ticket on its current
// helpdesk (none claimed, the claim of a failed attempt expired, or the ticket lives on the helpdesk the channel
// pointed to before). It returns the open alerts for the ticket.
func ticketRetry(ch store.Channel, members []store.Alert, logs map[int64][]store.AlertNotification, tickets map[int64]store.IncidentTicket, now time.Time) ([]store.Alert, bool) {
	if !ch.Enabled {
		return nil, false
	}
	if t, ok := tickets[ch.ID]; ok && t.Target == notify.TicketTarget(ch.Config) && (t.TicketID != "" || now.Sub(t.ClaimedAt) < ticketRetryAfter) {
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
// (queued while another instance is opening it). note nil: only open a missing ticket.
func (n *Notifier) ticketIncident(ctx context.Context, ch store.Channel, incidentID int64, opening notify.Message, note *notify.Message) {
	now := n.now()
	target := notify.TicketTarget(ch.Config)
	claimed, retry, t, err := n.st.ClaimIncidentTicket(ctx, incidentID, ch.ID, target, notify.NewTicketReference(), now, now.Add(-ticketRetryAfter))
	if err != nil {
		n.log.Warn("claim ticket failed", "channel", ch.Name, "incident", incidentID, "err", err)
		return
	}
	if claimed {
		err := n.ticketOp(ctx, ch, func(ctx context.Context, tk notify.Ticketer, _ notify.TicketConfig) error {
			var ref notify.TicketRef
			found := false
			if retry {
				// the earlier attempt may have opened the ticket and only its answer got lost
				var err error
				if ref, found, err = tk.Find(ctx, t.Ref); err != nil {
					return err
				}
			}
			if !found {
				var err error
				if ref, err = tk.Open(ctx, opening, t.Ref); err != nil {
					return err // the claim stays: the next attempt after ticketRetryAfter
				}
			}
			ok, err := n.st.SetIncidentTicket(ctx, incidentID, ch.ID, t.Ref, ref.ID, ref.Number, now)
			if err == nil && !ok {
				n.log.Warn("ticket opened for a helpdesk the channel no longer points to", "channel", ch.Name, "incident", incidentID, "ticket", ref.Number)
			} else if err == nil {
				n.log.Info("ticket opened", "channel", ch.Name, "incident", incidentID, "ticket", ref.Number)
			}
			return err
		})
		if err == nil {
			// notes and an all-clear queued while the ticket was being opened
			n.flushTicket(ctx, ch, incidentID)
		}
		return
	}
	if note == nil {
		return
	}
	if err := n.enqueueTicket(ctx, ch, incidentID, target, ticketNote, *note); err != nil {
		n.log.Warn("queue ticket note failed", "channel", ch.Name, "incident", incidentID, "err", err)
		return
	}
	n.flushTicket(ctx, ch, incidentID)
}

func (n *Notifier) enqueueTicket(ctx context.Context, ch store.Channel, incidentID int64, target, kind string, msg notify.Message) error {
	b, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	_, err = n.st.EnqueueTicketOps(ctx, incidentID, ch.ID, target, []store.TicketOp{{Kind: kind, Message: b}})
	return err
}

// ticketResolved closes the ticket of a resolved incident or adds the all-clear as a note (TicketConfig.OnResolve).
// While the ticket is still being opened, the all-clear waits in its queue.
func (n *Notifier) ticketResolved(ctx context.Context, ch store.Channel, incidentID int64, msg notify.Message) {
	if err := n.enqueueTicket(ctx, ch, incidentID, notify.TicketTarget(ch.Config), ticketResolve, msg); err != nil {
		n.log.Warn("queue ticket all-clear failed", "channel", ch.Name, "incident", incidentID, "err", err)
		return
	}
	n.flushTicket(ctx, ch, incidentID)
}

// flushTicket writes the queued notes and all-clear of an opened ticket, in order. A closed ticket is reopened for a
// note (and recorded as open only once the helpdesk did it). What fails goes back to the queue.
func (n *Notifier) flushTicket(ctx context.Context, ch store.Channel, incidentID int64) {
	now := n.now()
	t, ops, ok, err := n.st.TakeTicketOps(ctx, incidentID, ch.ID, notify.TicketTarget(ch.Config), now)
	if err != nil {
		n.log.Warn("take ticket notes failed", "channel", ch.Name, "incident", incidentID, "err", err)
		return
	}
	if !ok {
		return
	}
	closed := t.ClosedAt != nil
	// the state after a helpdesk call that worked: a store error must not repeat the call (a second note)
	setClosed := func(c bool) {
		closed = c
		if err := n.st.SetIncidentTicketClosed(ctx, incidentID, ch.ID, t.Ref, c, now); err != nil {
			n.log.Warn("store ticket state failed", "channel", ch.Name, "incident", incidentID, "err", err)
		}
	}
	done := 0
	err = n.ticketOp(ctx, ch, func(ctx context.Context, tk notify.Ticketer, cfg notify.TicketConfig) error {
		for _, op := range ops {
			var m notify.Message
			if err := json.Unmarshal(op.Message, &m); err != nil {
				done++ // unreadable: dropped
				continue
			}
			switch {
			case op.Kind == ticketNote:
				if err := tk.Note(ctx, t.TicketID, m, closed); err != nil {
					return err
				}
				if closed {
					setClosed(false)
				}
			case op.Kind == ticketResolve && closed:
				// closed already: nothing to add
			case op.Kind == ticketResolve && cfg.OnResolve == notify.OnResolveClose:
				// Close is idempotent: a ticket closed by an earlier attempt counts as done
				if err := tk.Close(ctx, t.TicketID, m); err != nil {
					return err
				}
				setClosed(true)
			case op.Kind == ticketResolve && cfg.OnResolve == notify.OnResolveNote:
				if err := tk.Note(ctx, t.TicketID, m, false); err != nil {
					return err
				}
			}
			done++
		}
		return nil
	})
	if err == nil || done >= len(ops) {
		return
	}
	rest := slices.Clone(ops[done:])
	rest[0].Attempts++
	if rest[0].Attempts >= ticketMaxAttempts {
		n.log.Warn("ticket note given up", "channel", ch.Name, "incident", incidentID, "kind", rest[0].Kind, "attempts", rest[0].Attempts)
		rest = rest[1:]
	}
	if len(rest) == 0 {
		return
	}
	if rerr := n.st.ReturnTicketOps(ctx, incidentID, ch.ID, t.Ref, rest, now.Add(ticketRetryAfter)); rerr != nil {
		n.log.Warn("requeue ticket notes failed", "channel", ch.Name, "incident", incidentID, "err", rerr)
	}
}

// lookupTicket handles the claim of a resolved incident whose ticket was not opened, with an all-clear (or notes)
// waiting: the helpdesk may have opened it although the answer got lost. Found by its reference, the ticket is stored
// and the waiting all-clear written; not found, nothing is opened for an incident that is over and the claim goes.
// The lookup is given up after ticketMaxAttempts.
func (n *Notifier) lookupTicket(ctx context.Context, ch store.Channel, incidentID int64) {
	now := n.now()
	claimed, retry, t, err := n.st.ClaimIncidentTicket(ctx, incidentID, ch.ID, notify.TicketTarget(ch.Config), notify.NewTicketReference(), now, now.Add(-ticketRetryAfter))
	if err != nil || !claimed {
		return
	}
	drop := func() {
		if err := n.st.DropIncidentTicket(ctx, incidentID, ch.ID, t.Ref); err != nil {
			n.log.Warn("drop ticket claim failed", "channel", ch.Name, "incident", incidentID, "err", err)
		}
	}
	if !retry {
		drop() // the channel points to another helpdesk now: the ticket of the old attempt is not looked for there
		return
	}
	found := false
	err = n.ticketOp(ctx, ch, func(ctx context.Context, tk notify.Ticketer, _ notify.TicketConfig) error {
		ref, ok, err := tk.Find(ctx, t.Ref)
		if err != nil || !ok {
			return err
		}
		found = true
		_, err = n.st.SetIncidentTicket(ctx, incidentID, ch.ID, t.Ref, ref.ID, ref.Number, now)
		return err
	})
	switch {
	case err == nil && found:
		n.flushTicket(ctx, ch, incidentID)
	case err == nil:
		drop()
	case t.Attempts >= ticketMaxAttempts:
		n.log.Warn("ticket lookup given up", "channel", ch.Name, "incident", incidentID, "attempts", t.Attempts)
		drop()
	}
}

// FlushTickets writes the queued notes and all-clears whose retry is due (see flushTicket) and looks for tickets of
// resolved incidents whose answer got lost (see lookupTicket); called every cycle.
func (n *Notifier) FlushTickets(ctx context.Context) {
	now := n.now()
	list, err := n.st.PendingIncidentTickets(ctx, now)
	if err != nil {
		n.log.Warn("load pending tickets failed", "err", err)
		return
	}
	unopened, err := n.st.UnopenedIncidentTickets(ctx, now.Add(-ticketRetryAfter))
	if err != nil {
		n.log.Warn("load unopened tickets failed", "err", err)
		return
	}
	if len(list)+len(unopened) == 0 {
		return
	}
	channels, err := n.st.ListChannels(ctx)
	if err != nil {
		n.log.Error("load channels failed", "err", err)
		return
	}
	for _, t := range list {
		i := slices.IndexFunc(channels, func(c store.Channel) bool { return c.ID == t.ChannelID })
		if i < 0 || channels[i].Type != notify.TypeTicket || !channels[i].Enabled {
			continue
		}
		n.flushTicket(ctx, channels[i], t.IncidentID)
	}
	for _, t := range unopened {
		i := slices.IndexFunc(channels, func(c store.Channel) bool { return c.ID == t.ChannelID })
		if i < 0 || channels[i].Type != notify.TypeTicket || !channels[i].Enabled {
			continue
		}
		n.lookupTicket(ctx, channels[i], t.IncidentID)
	}
}
