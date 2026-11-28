// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package alerting

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"ironwatch/internal/notify"
	"ironwatch/internal/store"
	"ironwatch/internal/vault"
)

// helpdesk is a minimal Zammad: tickets with their tags, articles and state.
type helpdesk struct {
	mu         sync.Mutex
	tickets    []*fakeTicket
	creates    int           // create requests, also failed ones
	fail       bool          // answer creates with 503
	loseAnswer bool          // open the ticket, but answer 504 (the answer got lost)
	failWrites bool          // answer articles and updates with 503
	delay      time.Duration // before answering a create
	requests   int           // all requests
}

type fakeTicket struct {
	title    string
	tags     string
	priority float64
	state    string
	articles []string // subjects
}

func newHelpdesk(t *testing.T) (*helpdesk, string) {
	h := &helpdesk{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		subject := func(a any) string { m, _ := a.(map[string]any); s, _ := m["subject"].(string); return s }
		h.mu.Lock()
		h.requests++
		h.mu.Unlock()
		if r.Method == http.MethodPost && r.URL.Path == "/api/v1/tickets" {
			h.mu.Lock()
			h.creates++
			fail, delay := h.fail, h.delay
			h.mu.Unlock()
			time.Sleep(delay)
			if fail {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			h.mu.Lock()
			defer h.mu.Unlock()
			p, _ := in["priority_id"].(float64)
			tags, _ := in["tags"].(string)
			h.tickets = append(h.tickets, &fakeTicket{title: in["title"].(string), tags: tags, priority: p, state: "new", articles: []string{subject(in["article"])}})
			if h.loseAnswer {
				w.WriteHeader(http.StatusGatewayTimeout)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id": len(h.tickets), "number": strconv.Itoa(86000 + len(h.tickets))})
			return
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		if r.Method == http.MethodGet && r.URL.Path == "/api/v1/tickets/search" {
			out := []map[string]any{}
			for i, tk := range h.tickets {
				if r.URL.Query().Get("query") == `tags:"`+tk.tags+`"` {
					out = append(out, map[string]any{"id": i + 1, "number": strconv.Itoa(86001 + i)})
				}
			}
			_ = json.NewEncoder(w).Encode(out)
			return
		}
		if r.Method == http.MethodGet {
			// tags or state of a ticket
			id, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/api/v1/tickets/"))
			if r.URL.Path == "/api/v1/tags" {
				id, _ = strconv.Atoi(r.URL.Query().Get("o_id"))
			}
			if id < 1 || id > len(h.tickets) {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			tk := h.tickets[id-1]
			_ = json.NewEncoder(w).Encode(map[string]any{"tags": []string{tk.tags}, "state": tk.state})
			return
		}
		if h.failWrites {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		var id int
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/ticket_articles":
			f, _ := in["ticket_id"].(float64)
			id = int(f)
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/api/v1/tickets/"):
			id, _ = strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/api/v1/tickets/"))
		}
		if id < 1 || id > len(h.tickets) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		tk := h.tickets[id-1]
		if a, ok := in["article"]; ok {
			tk.articles = append(tk.articles, subject(a))
		} else {
			tk.articles = append(tk.articles, subject(in))
		}
		if s, ok := in["state"].(string); ok {
			tk.state = s
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(ts.Close)
	return h, ts.URL
}

func (h *helpdesk) set(f func(h *helpdesk)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	f(h)
}

func (h *helpdesk) requestCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.requests
}

func (h *helpdesk) snapshot() ([]fakeTicket, int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]fakeTicket, 0, len(h.tickets))
	for _, t := range h.tickets {
		c := *t
		c.articles = append([]string(nil), t.articles...)
		out = append(out, c)
	}
	return out, h.creates
}

// addTicketChannel adds a Zammad channel for all alerts (German messages) to the fixture.
func addTicketChannel(t *testing.T, f *fixture, url, onResolve string) int64 {
	t.Helper()
	v, _ := vault.New(testKey)
	cfg := notify.TicketConfig{System: notify.TicketZammad, URL: url, OnResolve: onResolve, Group: "Monitoring", Customer: "ops@example.org"}
	secret := json.RawMessage(`{"token":"zammad-secret"}`)
	id, err := f.st.CreateChannel(context.Background(), store.ChannelInput{Name: "helpdesk", Type: notify.TypeTicket, Config: raw(cfg),
		Enabled: true, MinSeverity: "info", Locale: "de", SendResolved: onResolve != notify.OnResolveNone,
		SealSecret: func(id int64) ([]byte, error) { return v.SealRow(store.TableChannels, id, secret) }})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// An incident opens one ticket, a later alert is a note, the all-clear closes the ticket.
func TestIncidentTicket(t *testing.T) {
	f := incidentFixture(t)
	h, url := newHelpdesk(t)
	chID := addTicketChannel(t, f, url, notify.OnResolveClose)
	ctx := context.Background()

	f.setUsage(nil, map[string]float64{"srv-a": 97})
	f.eval()
	tickets, _ := h.snapshot()
	if len(tickets) != 1 || tickets[0].title != "[KRITISCH] srv-a: Arbeitsspeicher zu 97 % belegt" || tickets[0].priority != 3 {
		t.Fatalf("ticket: %+v", tickets)
	}
	inc := *firstIncident(f, "srv-a")
	list, err := f.st.IncidentTickets(ctx, []int64{inc})
	if err != nil || len(list) != 1 || list[0].TicketNumber != "86001" || list[0].ChannelID != chID || list[0].OpenedAt == nil {
		t.Fatalf("stored ticket: %+v %v", list, err)
	}

	// a second alert: held like on other channels, then one note
	f.now = f.now.Add(time.Minute)
	f.setUsage(map[string]float64{"srv-a": 95}, map[string]float64{"srv-a": 97})
	f.eval()
	f.now = f.now.Add(4 * time.Minute)
	f.setUsage(map[string]float64{"srv-a": 95}, map[string]float64{"srv-a": 97})
	f.eval()
	tickets, _ = h.snapshot()
	if len(tickets) != 1 || len(tickets[0].articles) != 2 || tickets[0].articles[1] != "[WARNUNG] Vorfall srv-a: 1 weiterer Alarm" {
		t.Fatalf("note: %+v", tickets)
	}
	if m := f.all.take(); len(m) != 2 {
		t.Fatalf("the other channel works as before: %s", titlesOf(m))
	}

	// memory recovers: the ticket stays open; then the CPU as well: closed with the all-clear
	f.now = f.now.Add(time.Minute)
	f.setUsage(map[string]float64{"srv-a": 95}, nil)
	f.eval()
	if tickets, _ = h.snapshot(); tickets[0].state != "new" {
		t.Fatalf("closed too early: %+v", tickets[0])
	}
	f.now = f.now.Add(time.Minute)
	f.setUsage(nil, nil)
	f.eval()
	tickets, _ = h.snapshot()
	if tickets[0].state != "closed" || tickets[0].articles[len(tickets[0].articles)-1] != "[BEHOBEN] Vorfall srv-a: alle 2 Alarme behoben" {
		t.Fatalf("not closed: %+v", tickets[0])
	}
	if list, _ = f.st.IncidentTickets(ctx, []int64{inc}); list[0].ClosedAt == nil {
		t.Fatalf("close not stored: %+v", list)
	}
	f.eval()
	if again, _ := h.snapshot(); len(again[0].articles) != len(tickets[0].articles) {
		t.Fatalf("closed twice: %+v", again[0])
	}

	// a new incident: a new ticket
	f.now = f.now.Add(time.Hour)
	f.setUsage(map[string]float64{"srv-a": 95}, nil)
	f.eval()
	if tickets, _ = h.snapshot(); len(tickets) != 2 || tickets[1].priority != 2 {
		t.Fatalf("second incident: %+v", tickets)
	}
}

// A helpdesk that does not answer: the error is shown at the channel, the ticket is opened later.
func TestIncidentTicketRetry(t *testing.T) {
	f := incidentFixture(t)
	h, url := newHelpdesk(t)
	chID := addTicketChannel(t, f, url, notify.OnResolveNote)
	ctx := context.Background()
	h.set(func(h *helpdesk) { h.fail = true })

	f.setUsage(nil, map[string]float64{"srv-a": 97})
	f.eval()
	ch, _ := f.st.Channel(ctx, chID)
	if ch.LastError == nil || !strings.Contains(*ch.LastError, "HTTP 503") || strings.Contains(*ch.LastError, "zammad-secret") {
		t.Fatalf("error not shown: %v", ch.LastError)
	}
	// within the retry delay: no new attempt
	h.set(func(h *helpdesk) { h.fail = false })
	f.now = f.now.Add(time.Minute)
	f.setUsage(nil, map[string]float64{"srv-a": 97})
	f.eval()
	if tickets, creates := h.snapshot(); len(tickets) != 0 || creates != 1 {
		t.Fatalf("retried too early: %d tickets, %d attempts", len(tickets), creates)
	}
	f.now = f.now.Add(ticketRetryAfter)
	f.setUsage(nil, map[string]float64{"srv-a": 97})
	f.eval()
	tickets, creates := h.snapshot()
	if len(tickets) != 1 || creates != 2 || tickets[0].title != "[KRITISCH] srv-a: Arbeitsspeicher zu 97 % belegt" {
		t.Fatalf("not retried: %+v (%d attempts)", tickets, creates)
	}
	if ch, _ = f.st.Channel(ctx, chID); ch.LastSuccessAt == nil {
		t.Fatal("success not recorded")
	}

	// all-clear as a note: the ticket stays open
	f.now = f.now.Add(time.Minute)
	f.setUsage(nil, nil)
	f.eval()
	tickets, _ = h.snapshot()
	if tickets[0].state != "new" || len(tickets[0].articles) != 2 || tickets[0].articles[1] != "[BEHOBEN] srv-a: Arbeitsspeicher zu 97 % belegt" {
		t.Fatalf("all-clear note: %+v", tickets[0])
	}
}

// ticketIncidentFixture inserts a firing alert with its incident and returns the incident.
func ticketIncidentFixture(t *testing.T, f *fixture) int64 {
	t.Helper()
	ctx := context.Background()
	v := 97.0
	now := f.now
	alertID, err := f.st.InsertAlert(ctx, store.Alert{Fingerprint: "mem", RuleKind: KindMemoryHigh, Severity: "critical", Status: "firing",
		Tenant: "acme", Site: "hq", Host: "srv-a", Value: &v, StartedAt: now, FiringAt: &now})
	if err != nil {
		t.Fatal(err)
	}
	inc, err := f.st.CreateIncident(ctx, alertID, store.Incident{Tenant: "acme", Site: "hq", Host: "srv-a", StartedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	return inc
}

// instance is a further notifier on the same store (another Ironwatch instance) with its own clock.
func instance(f *fixture, now *time.Time) *Notifier {
	vlt, _ := vault.New(testKey)
	n := NewNotifier(f.st, vlt, notify.Options{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	n.now = func() time.Time { return *now }
	return n
}

func ticketMsg(title string) notify.Message {
	return notify.Message{Status: notify.StatusFiring, Severity: notify.SeverityCritical, Title: title, Body: title}
}

// Several instances open one ticket per incident.
func TestIncidentTicketOnce(t *testing.T) {
	f := incidentFixture(t)
	h, url := newHelpdesk(t)
	chID := addTicketChannel(t, f, url, notify.OnResolveClose)
	ctx := context.Background()
	h.set(func(h *helpdesk) { h.delay = 200 * time.Millisecond })
	inc := ticketIncidentFixture(t, f)
	ch, _ := f.st.Channel(ctx, chID)
	now := f.now
	msg := ticketMsg("t")
	var wg sync.WaitGroup
	for range 4 {
		n := instance(f, &now)
		wg.Add(1)
		go func() {
			defer wg.Done()
			n.ticketIncident(ctx, ch, inc, msg, &msg)
		}()
	}
	wg.Wait()
	if tickets, creates := h.snapshot(); len(tickets) != 1 || creates != 1 {
		t.Fatalf("%d tickets, %d attempts", len(tickets), creates)
	}
}

// While one instance opens the ticket, another one adds a note and the all-clear: both wait for the ticket and are
// written once it is open. A note that fails is tried again later, a closed ticket counts as reopened only then.
func TestIncidentTicketQueue(t *testing.T) {
	f := incidentFixture(t)
	h, url := newHelpdesk(t)
	chID := addTicketChannel(t, f, url, notify.OnResolveClose)
	ctx := context.Background()
	h.set(func(h *helpdesk) { h.delay = 300 * time.Millisecond })
	inc := ticketIncidentFixture(t, f)
	ch, _ := f.st.Channel(ctx, chID)
	now := f.now
	a, b := instance(f, &now), instance(f, &now)

	opening := ticketMsg("opening")
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.ticketIncident(ctx, ch, inc, opening, &opening)
	}()
	time.Sleep(100 * time.Millisecond) // a is waiting for the helpdesk
	note := ticketMsg("joined")
	b.ticketIncident(ctx, ch, inc, ticketMsg("other opening"), &note)
	b.ticketResolved(ctx, ch, inc, ticketMsg("all clear"))
	<-done
	tickets, creates := h.snapshot()
	if len(tickets) != 1 || creates != 1 || strings.Join(tickets[0].articles, ",") != "opening,joined,all clear" || tickets[0].state != "closed" {
		t.Fatalf("queued note and all-clear: %+v (%d attempts)", tickets, creates)
	}
	list, _ := f.st.IncidentTickets(ctx, []int64{inc})
	if list[0].ClosedAt == nil {
		t.Fatalf("close not stored: %+v", list[0])
	}

	// a new alert reopens the ticket; the helpdesk refuses: the ticket stays recorded as closed, the note waits
	h.set(func(h *helpdesk) { h.failWrites = true })
	again := ticketMsg("again")
	b.ticketIncident(ctx, ch, inc, opening, &again)
	if list, _ = f.st.IncidentTickets(ctx, []int64{inc}); list[0].ClosedAt == nil {
		t.Fatal("recorded as reopened although the helpdesk refused")
	}
	h.set(func(h *helpdesk) { h.failWrites = false })
	b.FlushTickets(ctx)
	if tickets, _ = h.snapshot(); len(tickets[0].articles) != 3 {
		t.Fatalf("retried before the delay: %+v", tickets[0])
	}
	now = now.Add(ticketRetryAfter)
	b.FlushTickets(ctx)
	tickets, _ = h.snapshot()
	if tickets[0].state != "open" || tickets[0].articles[3] != "again" {
		t.Fatalf("note not retried: %+v", tickets[0])
	}
	if list, _ = f.st.IncidentTickets(ctx, []int64{inc}); list[0].ClosedAt != nil {
		t.Fatal("reopen not stored")
	}
	b.FlushTickets(ctx)
	if t2, _ := h.snapshot(); len(t2[0].articles) != 4 {
		t.Fatalf("note written twice: %+v", t2[0])
	}
}

// The answer to "open ticket" got lost: the next attempt finds the ticket by its reference instead of opening another.
func TestIncidentTicketLostAnswer(t *testing.T) {
	f := incidentFixture(t)
	h, url := newHelpdesk(t)
	addTicketChannel(t, f, url, notify.OnResolveClose)
	ctx := context.Background()
	h.set(func(h *helpdesk) { h.loseAnswer = true })

	f.setUsage(nil, map[string]float64{"srv-a": 97})
	f.eval()
	h.set(func(h *helpdesk) { h.loseAnswer = false })
	f.now = f.now.Add(ticketRetryAfter + time.Minute)
	f.setUsage(nil, map[string]float64{"srv-a": 97})
	f.eval()
	tickets, creates := h.snapshot()
	if len(tickets) != 1 || creates != 1 || !strings.HasPrefix(tickets[0].tags, "ironwatch-") {
		t.Fatalf("opened twice: %+v (%d attempts)", tickets, creates)
	}
	list, _ := f.st.IncidentTickets(ctx, []int64{*firstIncident(f, "srv-a")})
	if len(list) != 1 || list[0].TicketNumber != "86001" {
		t.Fatalf("found ticket not stored: %+v", list)
	}
	f.now = f.now.Add(time.Minute)
	f.setUsage(nil, nil)
	f.eval()
	if tickets, _ = h.snapshot(); tickets[0].state != "closed" {
		t.Fatalf("not closed: %+v", tickets[0])
	}
}

// Pointed to another helpdesk, the channel never touches the old ticket ID there: an open incident gets a new ticket,
// the all-clear of an old ticket goes nowhere.
func TestIncidentTicketTargetChange(t *testing.T) {
	f := incidentFixture(t)
	hA, urlA := newHelpdesk(t)
	hB, urlB := newHelpdesk(t)
	chID := addTicketChannel(t, f, urlA, notify.OnResolveClose)
	ctx := context.Background()
	repoint := func(url string) {
		cfg := notify.TicketConfig{System: notify.TicketZammad, URL: url, OnResolve: notify.OnResolveClose, Group: "Monitoring", Customer: "ops@example.org"}
		if err := f.st.UpdateChannel(ctx, chID, store.ChannelInput{Name: "helpdesk", Config: raw(cfg), Enabled: true, MinSeverity: "info",
			Locale: "de", SendResolved: true}); err != nil {
			t.Fatal(err)
		}
	}

	f.setUsage(nil, map[string]float64{"srv-a": 97})
	f.eval()
	repoint(urlB)
	seenA := hA.requestCount()
	f.now = f.now.Add(time.Minute)
	f.setUsage(nil, map[string]float64{"srv-a": 97})
	f.eval()
	f.now = f.now.Add(time.Minute)
	f.setUsage(nil, nil)
	f.eval()
	a, _ := hA.snapshot()
	b, _ := hB.snapshot()
	if hA.requestCount() != seenA || a[0].state != "new" {
		t.Fatalf("old helpdesk touched: %+v", a)
	}
	if len(b) != 1 || b[0].title != "[KRITISCH] srv-a: Arbeitsspeicher zu 97 % belegt" || b[0].state != "closed" {
		t.Fatalf("new helpdesk: %+v", b)
	}

	// a resolved incident whose ticket lives on the old helpdesk: no call at all
	f.now = f.now.Add(time.Hour)
	f.setUsage(nil, map[string]float64{"srv-a": 97})
	f.eval()
	repoint(urlA)
	seenA, seenB := hA.requestCount(), hB.requestCount()
	f.now = f.now.Add(time.Minute)
	f.setUsage(nil, nil)
	f.eval()
	if hA.requestCount() != seenA || hB.requestCount() != seenB {
		t.Fatalf("all-clear sent to a foreign ticket: A %d→%d, B %d→%d", seenA, hA.requestCount(), seenB, hB.requestCount())
	}
}

// The answer to "open ticket" got lost and the incident is resolved before the next attempt: the waiting all-clear
// closes the ticket found by its reference. Without a ticket in the helpdesk nothing is opened and the claim goes.
func TestIncidentTicketLostAnswerResolved(t *testing.T) {
	f := incidentFixture(t)
	h, url := newHelpdesk(t)
	addTicketChannel(t, f, url, notify.OnResolveClose)
	ctx := context.Background()

	h.set(func(h *helpdesk) { h.loseAnswer = true })
	f.setUsage(nil, map[string]float64{"srv-a": 97})
	f.eval()
	inc := *firstIncident(f, "srv-a")
	h.set(func(h *helpdesk) { h.loseAnswer = false })
	f.now = f.now.Add(time.Minute)
	f.setUsage(nil, nil)
	f.eval() // resolved: the all-clear waits at the claim
	if tickets, _ := h.snapshot(); tickets[0].state != "new" {
		t.Fatalf("closed without a known ticket: %+v", tickets[0])
	}
	f.now = f.now.Add(ticketRetryAfter)
	f.eval()
	tickets, creates := h.snapshot()
	if len(tickets) != 1 || creates != 1 || tickets[0].state != "closed" {
		t.Fatalf("not looked up and closed: %+v (%d attempts)", tickets, creates)
	}
	if list, _ := f.st.IncidentTickets(ctx, []int64{inc}); len(list) != 1 || list[0].TicketNumber != "86001" || list[0].ClosedAt == nil {
		t.Fatalf("stored: %+v", list)
	}

	// the helpdesk opened nothing: nothing is opened for the resolved incident, the claim is removed
	f.now = f.now.Add(time.Hour)
	h.set(func(h *helpdesk) { h.fail = true })
	f.setUsage(nil, map[string]float64{"srv-a": 97})
	f.eval()
	inc2 := *firstIncident(f, "srv-a")
	h.set(func(h *helpdesk) { h.fail = false })
	f.now = f.now.Add(time.Minute)
	f.setUsage(nil, nil)
	f.eval()
	f.now = f.now.Add(ticketRetryAfter)
	f.eval()
	if tickets, creates = h.snapshot(); len(tickets) != 1 || creates != 2 {
		t.Fatalf("opened a ticket for a resolved incident: %+v (%d attempts)", tickets, creates)
	}
	if list, _ := f.st.IncidentTickets(ctx, []int64{inc2}); len(list) != 0 {
		t.Fatalf("claim left: %+v", list)
	}
}

// Closing a ticket that is closed in the helpdesk already (an attempt whose outcome was not stored) adds nothing; a
// note the helpdesk keeps refusing is given up after ticketMaxAttempts.
func TestIncidentTicketIdempotentAndBounded(t *testing.T) {
	f := incidentFixture(t)
	h, url := newHelpdesk(t)
	chID := addTicketChannel(t, f, url, notify.OnResolveClose)
	ctx := context.Background()
	inc := ticketIncidentFixture(t, f)
	ch, _ := f.st.Channel(ctx, chID)
	now := f.now
	n := instance(f, &now)
	opening := ticketMsg("opening")
	n.ticketIncident(ctx, ch, inc, opening, &opening)

	h.set(func(h *helpdesk) { h.tickets[0].state = "closed" }) // closed, but not recorded
	n.ticketResolved(ctx, ch, inc, ticketMsg("all clear"))
	tickets, _ := h.snapshot()
	if len(tickets[0].articles) != 1 {
		t.Fatalf("closed twice: %+v", tickets[0])
	}
	if list, _ := f.st.IncidentTickets(ctx, []int64{inc}); list[0].ClosedAt == nil {
		t.Fatal("close not stored")
	}

	h.set(func(h *helpdesk) { h.failWrites = true })
	again := ticketMsg("again")
	n.ticketIncident(ctx, ch, inc, opening, &again)
	for i := 0; i < ticketMaxAttempts+2; i++ {
		now = now.Add(ticketRetryAfter)
		n.FlushTickets(ctx)
	}
	if pending, _ := f.st.PendingIncidentTickets(ctx, now.Add(time.Hour)); len(pending) != 0 {
		t.Fatalf("note retried forever: %+v", pending)
	}
	h.set(func(h *helpdesk) { h.failWrites = false })
	now = now.Add(ticketRetryAfter)
	n.FlushTickets(ctx)
	if tickets, _ = h.snapshot(); len(tickets[0].articles) != 1 {
		t.Fatalf("given-up note written: %+v", tickets[0])
	}
}
