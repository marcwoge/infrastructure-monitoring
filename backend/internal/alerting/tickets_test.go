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

// helpdesk is a minimal Zammad: tickets with their articles and state.
type helpdesk struct {
	mu      sync.Mutex
	tickets []*fakeTicket
	creates int           // create requests, also failed ones
	fail    bool          // answer creates with 503
	delay   time.Duration // before answering a create
}

type fakeTicket struct {
	title    string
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
			h.tickets = append(h.tickets, &fakeTicket{title: in["title"].(string), priority: p, state: "new", articles: []string{subject(in["article"])}})
			_ = json.NewEncoder(w).Encode(map[string]any{"id": len(h.tickets), "number": strconv.Itoa(86000 + len(h.tickets))})
			return
		}
		h.mu.Lock()
		defer h.mu.Unlock()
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
	h.fail = true

	f.setUsage(nil, map[string]float64{"srv-a": 97})
	f.eval()
	ch, _ := f.st.Channel(ctx, chID)
	if ch.LastError == nil || !strings.Contains(*ch.LastError, "HTTP 503") || strings.Contains(*ch.LastError, "zammad-secret") {
		t.Fatalf("error not shown: %v", ch.LastError)
	}
	// within the retry delay: no new attempt
	h.mu.Lock()
	h.fail = false
	h.mu.Unlock()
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

// Several instances open one ticket per incident.
func TestIncidentTicketOnce(t *testing.T) {
	f := incidentFixture(t)
	h, url := newHelpdesk(t)
	chID := addTicketChannel(t, f, url, notify.OnResolveClose)
	ctx := context.Background()
	h.delay = 200 * time.Millisecond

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
	ch, _ := f.st.Channel(ctx, chID)
	vlt, _ := vault.New(testKey)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	msg := notify.Message{Status: notify.StatusFiring, Severity: notify.SeverityCritical, Title: "t", Body: "b"}
	var wg sync.WaitGroup
	for range 4 {
		n := NewNotifier(f.st, vlt, notify.Options{}, log)
		n.now = func() time.Time { return now }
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
