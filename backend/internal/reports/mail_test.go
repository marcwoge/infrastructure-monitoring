// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package reports

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"ironwatch/internal/alerting"
	"ironwatch/internal/notify"
	"ironwatch/internal/store"
	"ironwatch/internal/testdb"
	"ironwatch/internal/vault"
)

// smtpSink accepts any number of mails and remembers them.
type smtpSink struct {
	mu    sync.Mutex
	mails []string
	port  int
}

func (s *smtpSink) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.mails)
}

func newSMTPSink(t *testing.T) *smtpSink {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	s := &smtpSink{port: ln.Addr().(*net.TCPAddr).Port}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(conn)
		}
	}()
	return s
}

func (s *smtpSink) serve(conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	say := func(m string) { _, _ = io.WriteString(conn, m+"\r\n") }
	say("220 sink ESMTP")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "MAIL"), strings.HasPrefix(cmd, "RCPT"):
			say("250 ok")
		case cmd == "DATA":
			say("354 go")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil || l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			s.mu.Lock()
			s.mails = append(s.mails, b.String())
			s.mu.Unlock()
			say("250 queued")
		case cmd == "QUIT":
			say("221 bye")
			return
		default:
			say("250 ok")
		}
	}
}

func emailChannel(t *testing.T, st *store.Store, name string, port int) int64 {
	t.Helper()
	cfg, _ := json.Marshal(notify.EmailConfig{Host: "127.0.0.1", Port: port, Security: "none", From: "reports@msp.example", To: []string{"noc@msp.example"}})
	id, err := st.CreateChannel(context.Background(), store.ChannelInput{Name: name, Type: notify.TypeEmail, Config: cfg, Enabled: true,
		MinSeverity: "critical", Locale: "de"})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestMonthlyMailIsSentOnce(t *testing.T) {
	st, dbURL := testdb.NewWithURL(t)
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	v, _ := vault.New("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	notifier := alerting.NewNotifier(st, v, notify.Options{}, log)
	sink := newSMTPSink(t)

	acme, err := st.CreateTenant(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	broken, _ := st.CreateTenant(ctx, "broken", "Broken")
	fresh, _ := st.CreateTenant(ctx, "fresh", "Fresh")
	quiet, _ := st.CreateTenant(ctx, "quiet", "Quiet")
	good := emailChannel(t, st, "mail", sink.port)
	// a port nobody listens on
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	deadPort := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	dead := emailChannel(t, st, "dead", deadPort)

	save := func(tenant int64, enabled bool, ch int64, recipients ...string) {
		t.Helper()
		if err := st.SaveReportSettings(ctx, store.ReportSettings{TenantID: tenant, SLATarget: 99.5, Enabled: enabled, ChannelID: &ch,
			Recipients: recipients, Locale: "en"}); err != nil {
			t.Fatal(err)
		}
	}
	save(acme.ID, true, good, "customer@acme.example")
	save(broken.ID, true, dead)
	save(fresh.ID, true, good)
	save(quiet.ID, false, good)
	// acme and broken were switched on long ago; fresh only now (its first full month has not ended yet)
	testdb.Exec(t, dbURL, `UPDATE tenant_reports SET enabled_since = now() - interval '90 days' WHERE tenant_id <> $1`, fresh.ID)

	now := time.Now()
	m := &Mailer{St: st, Notifier: notifier, Log: log, Now: func() time.Time { return now }}
	m.RunOnce(ctx)
	m.RunOnce(ctx)                                                                                                      // same cycle repeated
	(&Mailer{St: st, Notifier: notifier, Log: log, Now: func() time.Time { return now.Add(time.Minute) }}).RunOnce(ctx) // "restart"
	if n := sink.count(); n != 1 {
		t.Fatalf("%d mails, want exactly 1", n)
	}
	mail := sink.mails[0]
	for _, want := range []string{"To: customer@acme.example", "multipart/mixed", "application/pdf", "Subject: "} {
		if !strings.Contains(mail, want) {
			t.Fatalf("mail misses %q:\n%.600s", want, mail)
		}
	}

	loc := notifier.Settings(ctx).Location()
	from, _ := PreviousMonth(now, loc)
	if d, err := st.ReportDeliveryFor(ctx, acme.ID, from); err != nil || d.Status != "sent" || d.Attempts != 1 {
		t.Fatalf("acme delivery: %+v %v", d, err)
	}
	d, err := st.ReportDeliveryFor(ctx, broken.ID, from)
	if err != nil || d.Status != "failed" || d.Attempts != 1 || d.Error == nil {
		t.Fatalf("broken delivery: %+v %v", d, err)
	}
	for _, id := range []int64{fresh.ID, quiet.ID} {
		if _, err := st.ReportDeliveryFor(ctx, id, from); err != store.ErrNotFound {
			t.Fatalf("tenant %d must not be sent: %v", id, err)
		}
	}

	// a failed delivery is retried after an hour, at most three attempts in total
	for attempt := 2; attempt <= 4; attempt++ {
		testdb.Exec(t, dbURL, `UPDATE report_deliveries SET updated_at = now() - interval '2 hours' WHERE tenant_id = $1`, broken.ID)
		m.RunOnce(ctx)
		d, _ = st.ReportDeliveryFor(ctx, broken.ID, from)
		if want := min(attempt, maxAttempts); d.Attempts != want || d.Status != "failed" {
			t.Fatalf("attempt %d: %+v", attempt, d)
		}
	}
	if sink.count() != 1 {
		t.Fatalf("acme sent again: %d mails", sink.count())
	}

	// a delivery interrupted while sending (e.g. a crash) is never repeated
	testdb.Exec(t, dbURL, `UPDATE report_deliveries SET status = 'sending', updated_at = now() - interval '1 day' WHERE tenant_id = $1`, acme.ID)
	m.RunOnce(ctx)
	if sink.count() != 1 {
		t.Fatal("an interrupted delivery was repeated")
	}

	// two months later the next report is due, also for the tenant switched on in between (broken fails again)
	next := &Mailer{St: st, Notifier: notifier, Log: log, Now: func() time.Time { return now.AddDate(0, 2, 0) }}
	next.RunOnce(ctx)
	if sink.count() != 3 {
		t.Fatalf("two months later: %d mails, want 3", sink.count())
	}

	// sends and failures are in the audit log
	entries, err := st.ListAudit(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	actions := map[string]int{}
	for _, e := range entries {
		if e.Actor == "system" {
			actions[e.Action+":"+e.Target]++
		}
	}
	if actions["report.sent:acme"] != 2 || actions["report.failed:broken"] != 4 || actions["report.sent:fresh"] != 1 {
		t.Fatalf("audit: %v", actions)
	}
}
