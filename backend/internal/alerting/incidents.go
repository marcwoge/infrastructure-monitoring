// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package alerting

import (
	"context"
	"errors"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"ironwatch/internal/notify"
	"ironwatch/internal/store"
)

// Incidents: one cause often trips several rules at once – a full disk stops a service, its check fails, the log
// error rate rises. Firing alerts of the same system that start within a short window (Settings.IncidentWindow
// after the last alert of the incident), alerts of other systems at the same site within that window, and
// follow-on faults of a failed system form one incident. Its channels get one message with all its alerts, alerts
// joining later at most one bundled update per window, and one all-clear when every alert is resolved.

// pickIncident chooses the open incident an alert (firing at "at") joins: the incident of the failed system it is a
// follow-on fault of, else the one of its own system, else one at its site – the last two only within the window.
// byHost maps systems to the newest incident with an open alert of (or caused by) that system.
func pickIncident(a store.Alert, at time.Time, incidents []*store.Incident, byHost map[SystemKey]int64, window time.Duration) (int64, bool) {
	find := func(id int64) *store.Incident {
		for _, inc := range incidents {
			if inc.ID == id {
				return inc
			}
		}
		return nil
	}
	within := func(inc *store.Incident) bool {
		d := at.Sub(inc.LastAlertAt)
		return inc.Tenant == a.Tenant && d <= window && d >= -window
	}
	if a.CausedBy != nil {
		tenant, host, _ := strings.Cut(*a.CausedBy, "/")
		if id, ok := byHost[keyOf(tenant, host)]; ok && find(id) != nil {
			return id, true
		}
	}
	if a.Host != "" {
		if id, ok := byHost[keyOf(a.Tenant, a.Host)]; ok {
			if inc := find(id); inc != nil && within(inc) {
				return id, true
			}
		}
	}
	if a.Site == "" {
		return 0, false
	}
	var best *store.Incident
	for _, inc := range incidents {
		if inc.Site == a.Site && within(inc) && (best == nil || inc.LastAlertAt.After(best.LastAlertAt)) {
			best = inc
		}
	}
	if best == nil {
		return 0, false
	}
	return best.ID, true
}

// incidentKeys are the systems an alert stands for when grouping: its own and the one it is a follow-on fault of.
func incidentKeys(a store.Alert) []SystemKey {
	var keys []SystemKey
	if a.Host != "" {
		keys = append(keys, keyOf(a.Tenant, a.Host))
	}
	if a.CausedBy != nil {
		tenant, host, _ := strings.Cut(*a.CausedBy, "/")
		keys = append(keys, keyOf(tenant, host))
	}
	return keys
}

// updateIncidents assigns every firing alert that has no incident yet to an incident, oldest first.
func (e *Engine) updateIncidents(ctx context.Context, window time.Duration) error {
	open, err := e.st.OpenAlerts(ctx)
	if err != nil {
		return err
	}
	list, err := e.st.OpenIncidents(ctx)
	if err != nil {
		return err
	}
	incidents := make([]*store.Incident, 0, len(list))
	byID := map[int64]*store.Incident{}
	for i := range list {
		incidents = append(incidents, &list[i])
		byID[list[i].ID] = &list[i]
	}
	byHost := map[SystemKey]int64{}
	note := func(a store.Alert, id int64) {
		for _, k := range incidentKeys(a) {
			if cur, ok := byHost[k]; !ok || byID[cur] == nil || !byID[cur].LastAlertAt.After(byID[id].LastAlertAt) {
				byHost[k] = id
			}
		}
	}
	var todo []store.Alert
	for _, a := range open {
		switch {
		case a.IncidentID != nil && byID[*a.IncidentID] != nil:
			note(a, *a.IncidentID)
		case a.IncidentID == nil && a.Status == "firing":
			todo = append(todo, a)
		}
	}
	sort.SliceStable(todo, func(i, j int) bool {
		ti, tj := firingSince(todo[i]), firingSince(todo[j])
		if !ti.Equal(tj) {
			return ti.Before(tj)
		}
		return todo[i].ID < todo[j].ID
	})
	for _, a := range todo {
		at := firingSince(a)
		id, ok := pickIncident(a, at, incidents, byHost, window)
		if ok {
			err := e.st.JoinIncident(ctx, a.ID, id, a.Host, at)
			if errors.Is(err, store.ErrNotFound) {
				// resolved meanwhile (another instance): forget it, the alert opens an incident of its own
				incidents = slices.DeleteFunc(incidents, func(i *store.Incident) bool { return i.ID == id })
				delete(byID, id)
				for k, v := range byHost {
					if v == id {
						delete(byHost, k)
					}
				}
				ok = false
			} else if err != nil {
				return err
			}
		}
		if ok {
			inc := byID[id]
			if at.After(inc.LastAlertAt) {
				inc.LastAlertAt = at
			}
			if !strings.EqualFold(inc.Host, a.Host) {
				inc.Host = ""
			}
			note(a, id)
			continue
		}
		inc := store.Incident{Tenant: a.Tenant, Site: a.Site, Host: a.Host, StartedAt: at, LastAlertAt: at}
		id, err := e.st.CreateIncident(ctx, a.ID, inc)
		if err != nil {
			return err
		}
		if id == 0 {
			continue // assigned by another instance
		}
		inc.ID = id
		incidents = append(incidents, &inc)
		byID[id] = &inc
		note(a, id)
	}
	return nil
}

// closeIncidents sends the all-clear of resolved incident alerts (see IncidentResolved) and closes incidents whose
// alerts are all resolved.
func (e *Engine) closeIncidents(ctx context.Context, now time.Time) error {
	// afterwards: ticket notes and all-clears that waited for their ticket or failed before
	defer e.notifier.FlushTickets(ctx)
	waiting, err := e.st.IncidentsAwaitingAllClear(ctx)
	if err != nil {
		return err
	}
	list, err := e.st.OpenIncidents(ctx)
	if err != nil {
		return err
	}
	ids := slices.Clone(waiting)
	for _, inc := range list {
		if !slices.Contains(ids, inc.ID) {
			ids = append(ids, inc.ID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	members, err := e.st.IncidentAlerts(ctx, ids)
	if err != nil {
		return err
	}
	for _, id := range waiting {
		e.notifier.IncidentResolved(ctx, members[id], e.incidents)
	}
	for _, inc := range list {
		if slices.ContainsFunc(members[inc.ID], func(a store.Alert) bool { return a.Status != "resolved" }) {
			continue
		}
		if _, err := e.st.ResolveIncident(ctx, inc.ID, now); err != nil {
			return err
		}
	}
	return nil
}

// sortIncident orders the alerts of an incident: the first to fire (the likely cause) first, of those firing at
// the same time the most severe.
func sortIncident(list []store.Alert) {
	sort.SliceStable(list, func(i, j int) bool {
		ti, tj := firingSince(list[i]), firingSince(list[j])
		if !ti.Equal(tj) {
			return ti.Before(tj)
		}
		if ri, rj := notify.Severity(list[i].Severity).Rank(), notify.Severity(list[j].Severity).Rank(); ri != rj {
			return ri > rj
		}
		return list[i].ID < list[j].ID
	})
}

// DispatchIncident notifies the due alerts of one incident (members: all its alerts, also resolved ones; due: the
// ids that may be notified now, see Engine.dispatch). Per channel, every alert that is due there (see dueOn) goes
// into one message. Once a channel got a message about the incident, it gets the next one no sooner than window
// later: alerts joining meanwhile are collected into one update. An incident of a single alert is sent as before.
func (n *Notifier) DispatchIncident(ctx context.Context, members []store.Alert, due map[int64]bool, window time.Duration) {
	if len(members) == 0 {
		return
	}
	members = slices.Clone(members)
	sortIncident(members)
	channels, err := n.st.ListChannels(ctx)
	if err != nil {
		n.log.Error("load channels failed", "err", err)
		return
	}
	ids := make([]int64, 0, len(members))
	for _, a := range members {
		ids = append(ids, a.ID)
	}
	logs, err := n.st.AlertNotifications(ctx, ids)
	if err != nil {
		n.log.Error("load notification log failed", "err", err)
		return
	}
	settings := n.Settings(ctx)
	loc := settings.Location()
	product := n.productName(ctx)
	now := n.now()

	var tickets map[int64]store.IncidentTicket // of this incident, by channel (loaded if there is a ticket channel)
	incidentID := members[0].IncidentID
	if incidentID != nil && slices.ContainsFunc(channels, func(c store.Channel) bool { return c.Enabled && c.Type == notify.TypeTicket }) {
		if tickets, err = n.incidentTickets(ctx, *incidentID); err != nil {
			n.log.Warn("load incident tickets failed", "incident", *incidentID, "err", err)
		}
	}

	var wg sync.WaitGroup
	notified := map[int64]bool{}
	for _, ch := range channels {
		plan := planIncident(ch, members, logs, due, settings, window, loc, now)
		if ch.Type == notify.TypeTicket && len(plan.send) == 0 && incidentID != nil && tickets != nil {
			// a ticket the helpdesk did not open (unreachable) is opened again once the claim of the attempt expired
			if retry, ok := ticketRetry(ch, members, logs, tickets, now); ok {
				msg := n.ticketOpening(ch, retry, members, product, settings.BaseURL, loc, now)
				wg.Add(1)
				go func() {
					defer wg.Done()
					n.ticketIncident(ctx, ch, *incidentID, msg, nil)
				}()
			}
			continue
		}
		if len(plan.send) == 0 {
			continue
		}
		var msg notify.Message
		if plan.single {
			a := plan.send[0]
			msg = Render(ch.Locale, a, notify.StatusFiring, product, settings.BaseURL, loc, now)
			if plan.escalatedSince != nil {
				msg.Body += "\n" + escalationLine(ch.Locale, now.Sub(*plan.escalatedSince))
			}
		} else {
			msg = RenderIncident(ch.Locale, plan.send, plan.others, visibleTo(ch, members), plan.known, product, settings.BaseURL, loc, now)
			if plan.escalatedSince != nil {
				msg.Body += "\n\n" + escalationLine(ch.Locale, now.Sub(*plan.escalatedSince))
			}
		}
		for _, a := range plan.send {
			if err := n.st.RecordAlertNotification(ctx, a.ID, ch.ID, now); err != nil {
				n.log.Warn("record notification failed", "alert", a.ID, "channel", ch.Name, "err", err)
			}
			notified[a.ID] = true
		}
		if ch.Type == notify.TypeTicket {
			if incidentID == nil {
				continue
			}
			// a new ticket describes everything open the channel is concerned with, a note only what this message says
			opening := n.ticketOpening(ch, append(slices.Clone(plan.send), plan.others...), members, product, settings.BaseURL, loc, now)
			wg.Add(1)
			go func() {
				defer wg.Done()
				n.ticketIncident(ctx, ch, *incidentID, opening, &msg)
			}()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			n.deliver(ctx, ch, msg)
		}()
	}
	wg.Wait()
	for id := range notified {
		if err := n.st.MarkAlertNotified(ctx, id, now); err != nil {
			n.log.Warn("mark notified failed", "alert", id, "err", err)
		}
	}
}

// visibleTo filters the alerts a tenant-specific channel may see.
func visibleTo(ch store.Channel, list []store.Alert) []store.Alert {
	var out []store.Alert
	for _, a := range list {
		if ch.TenantSlug == nil || *ch.TenantSlug == a.Tenant {
			out = append(out, a)
		}
	}
	return out
}

// incidentPlan is what one channel gets about an incident in this cycle.
type incidentPlan struct {
	send   []store.Alert  // the alerts this message notifies
	others []store.Alert  // further open alerts of the incident the channel would get (context)
	update bool           // the channel already got a message about the incident
	known  map[int64]bool // alerts the channel was already told about (sent again: reminders)
	single bool           // a lone alert: the usual alert message
	// escalatedSince is when the earliest alert sent as an escalation step began firing (nil: no escalation).
	escalatedSince *time.Time
}

// planIncident decides what a channel gets about an incident now. members are sorted by firing time.
func planIncident(ch store.Channel, members []store.Alert, logs map[int64][]store.AlertNotification, due map[int64]bool,
	settings Settings, window time.Duration, loc *time.Location, now time.Time) incidentPlan {
	var p incidentPlan
	var last time.Time // last message about the incident on this channel
	known := map[int64]bool{}
	sentRank := 0 // the most severe alert of the incident this channel was told about
	for _, a := range members {
		for _, l := range logs[a.ID] {
			if l.ChannelID != ch.ID {
				continue
			}
			known[a.ID] = true
			sentRank = max(sentRank, notify.Severity(a.Severity).Rank())
			if l.Last.After(last) {
				last = l.Last
			}
		}
	}
	p.known = known
	sending := map[int64]bool{}
	for _, a := range members {
		if !due[a.ID] {
			continue
		}
		var prev *store.AlertNotification
		for _, l := range logs[a.ID] {
			if l.ChannelID == ch.ID {
				prev = &l
			}
		}
		ok, escalated := dueOn(ch, a, prev, repeatEvery(settings, a), loc, now)
		if !ok {
			continue
		}
		p.send = append(p.send, a)
		sending[a.ID] = true
		if escalated && (p.escalatedSince == nil || firingSince(a).Before(*p.escalatedSince)) {
			t := firingSince(a)
			p.escalatedSince = &t
		}
	}
	if len(p.send) == 0 {
		return p
	}
	// rate limit: alerts joining an incident the channel knows about wait for one bundled update – unless one is more
	// severe than anything the channel was told about the incident (a warning must not delay a critical alert)
	worse := slices.ContainsFunc(p.send, func(a store.Alert) bool { return notify.Severity(a.Severity).Rank() > sentRank })
	if !last.IsZero() && now.Sub(last) < window && !worse {
		return incidentPlan{}
	}
	p.update = !last.IsZero()
	for _, a := range members {
		if a.Status != "resolved" && !sending[a.ID] && matches(ch, a, notify.StatusFiring) {
			p.others = append(p.others, a)
		}
	}
	// a lone alert (also when repeated) keeps the usual message
	p.single = len(p.send) == 1 && len(p.others) == 0
	for id := range known {
		if !sending[id] {
			p.single = false
		}
	}
	return p
}

// IncidentResolved tells the channels that were notified about resolved alerts of an incident (and want resolved
// messages) that they are resolved. Grouped, a channel gets one all-clear once no open alert of the incident
// concerns it (by tenant and minimum severity) – a channel for critical alerts learns that the critical alert is
// over even while a warning of the incident stays open. Not grouped (incidents switched off meanwhile), every alert
// gets its own resolved message. Events (see IsEventKind) get none: an event that left its time window has not been
// fixed. Each alert is told to each channel once (also with several instances).
func (n *Notifier) IncidentResolved(ctx context.Context, members []store.Alert, grouped bool) {
	if len(members) == 0 {
		return
	}
	members = slices.Clone(members)
	sortIncident(members)
	ids := make([]int64, 0, len(members))
	for _, a := range members {
		ids = append(ids, a.ID)
	}
	logs, err := n.st.AlertNotifications(ctx, ids)
	if err != nil {
		n.log.Error("load notification log failed", "err", err)
		return
	}
	channels, err := n.st.ListChannels(ctx)
	if err != nil {
		n.log.Error("load channels failed", "err", err)
		return
	}
	settings := n.Settings(ctx)
	loc := settings.Location()
	product := n.productName(ctx)
	now := n.now()
	var wg sync.WaitGroup
	for _, ch := range channels {
		var pending []int64
		for _, a := range members {
			if a.Status != "resolved" {
				continue
			}
			if slices.ContainsFunc(logs[a.ID], func(l store.AlertNotification) bool { return l.ChannelID == ch.ID && l.ResolvedAt == nil }) {
				pending = append(pending, a.ID)
			}
		}
		if len(pending) == 0 {
			continue
		}
		// a ticket belongs to the incident: it is always treated as grouped
		grouped := grouped || ch.Type == notify.TypeTicket
		// wait while an open alert of the incident concerns this channel
		if grouped && slices.ContainsFunc(members, func(a store.Alert) bool { return a.Status != "resolved" && matches(ch, a, notify.StatusFiring) }) {
			continue
		}
		claimed, err := n.st.ClaimResolvedNotice(ctx, ch.ID, pending, now)
		if err != nil {
			n.log.Warn("record all-clear failed", "channel", ch.Name, "err", err)
			continue
		}
		var told []store.Alert
		for _, a := range members {
			if slices.Contains(claimed, a.ID) && !IsEventKind(a.RuleKind) && matches(ch, a, notify.StatusResolved) {
				told = append(told, a)
			}
		}
		if len(told) == 0 {
			continue
		}
		var msgs []notify.Message
		if grouped {
			// the alerts of the incident this channel is concerned with (all resolved now)
			var rel []store.Alert
			for _, a := range members {
				if a.Status == "resolved" && matches(ch, a, notify.StatusFiring) {
					rel = append(rel, a)
				}
			}
			if len(rel) <= 1 {
				msgs = append(msgs, Render(ch.Locale, told[0], notify.StatusResolved, product, settings.BaseURL, loc, now))
			} else {
				msgs = append(msgs, RenderIncidentResolved(ch.Locale, rel, product, settings.BaseURL, loc, now))
			}
		} else {
			for _, a := range told {
				msgs = append(msgs, Render(ch.Locale, a, notify.StatusResolved, product, settings.BaseURL, loc, now))
			}
		}
		if ch.Type == notify.TypeTicket {
			if id := members[0].IncidentID; id != nil {
				wg.Add(1)
				go func() {
					defer wg.Done()
					n.ticketResolved(ctx, ch, *id, msgs[0])
				}()
			}
			continue
		}
		for _, msg := range msgs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				n.deliver(ctx, ch, msg)
			}()
		}
	}
	wg.Wait()
}
