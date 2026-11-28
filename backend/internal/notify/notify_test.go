// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package notify

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ironwatch/internal/netguard"
)

var msg = Message{
	Status: StatusFiring, Severity: SeverityCritical, Product: "Acme Monitor",
	Title: "[KRITISCH] srv-a: Festplatte C: zu 95 % voll", Body: "Wert: 95 %\nSchwelle: 90 %", Link: "http://x.example/#/alerts",
}

func raw(v any) json.RawMessage { b, _ := json.Marshal(v); return b }

func TestValidate(t *testing.T) {
	ok := []struct {
		typ            string
		config, secret any
	}{
		{TypeEmail, EmailConfig{Host: "mail", Port: 587, Security: "starttls", From: "Mon <mon@x.de>", To: []string{"a@x.de"}}, nil},
		{TypeTelegram, TelegramConfig{ChatID: "-100123"}, TelegramSecret{BotToken: "1:abc"}},
		{TypeTelegram, TelegramConfig{ChatID: "@ops_alerts"}, TelegramSecret{BotToken: "1:abc"}},
		{TypeNtfy, NtfyConfig{Topic: "ironwatch-alerts"}, nil},
		{TypeWebhook, WebhookConfig{URL: "https://hooks.example/x"}, nil},
	}
	for _, c := range ok {
		if err := Validate(c.typ, raw(c.config), raw(c.secret), true); err != nil {
			t.Errorf("%s: %v", c.typ, err)
		}
	}

	bad := []struct {
		typ, field     string
		config, secret any
	}{
		{TypeEmail, "config.port", EmailConfig{Host: "m", Port: 0, Security: "tls", From: "a@x.de", To: []string{"b@x.de"}}, nil},
		{TypeEmail, "config.security", EmailConfig{Host: "m", Port: 25, Security: "ssl", From: "a@x.de", To: []string{"b@x.de"}}, nil},
		{TypeEmail, "config.to", EmailConfig{Host: "m", Port: 25, Security: "none", From: "a@x.de", To: []string{"nope"}}, nil},
		{TypeTelegram, "config.chatId", TelegramConfig{ChatID: "abc"}, TelegramSecret{BotToken: "1:abc"}},
		{TypeTelegram, "secret.botToken", TelegramConfig{ChatID: "1"}, nil},
		{TypeNtfy, "config.topic", NtfyConfig{Topic: "a/b"}, nil},
		{TypeNtfy, "config.serverUrl", NtfyConfig{ServerURL: "ntfy.sh", Topic: "x"}, nil},
		{TypeWebhook, "config.url", WebhookConfig{URL: "file:///etc/passwd"}, nil},
		{"pager", "type", nil, nil},
	}
	for _, c := range bad {
		err := Validate(c.typ, raw(c.config), raw(c.secret), true)
		var fe *FieldError
		if !errors.As(err, &fe) || fe.Field != c.field {
			t.Errorf("%s/%s: got %v", c.typ, c.field, err)
		}
	}
	// keeping the stored secret on update
	if err := Validate(TypeTelegram, raw(TelegramConfig{ChatID: "1"}), nil, false); err != nil {
		t.Fatal(err)
	}
}

func TestTelegram(t *testing.T) {
	var got map[string]any
	var path string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&got)
		if got["chat_id"] == "-1" {
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"ok":false,"description":"Bad Request: chat not found"}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer ts.Close()

	s, err := Build(TypeTelegram, raw(TelegramConfig{ChatID: "42"}), raw(TelegramSecret{BotToken: "123:SECRET"}), Options{TelegramAPI: ts.URL})
	if err != nil {
		t.Fatal(err)
	}
	m := msg
	m.Body = "<script>&"
	if err := s.Send(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	if path != "/bot123:SECRET/sendMessage" || got["parse_mode"] != "HTML" {
		t.Fatalf("%s %v", path, got)
	}
	if text := got["text"].(string); !strings.Contains(text, "&lt;script&gt;&amp;") || !strings.Contains(text, "<b>[KRITISCH]") {
		t.Fatalf("not escaped: %q", text)
	}

	s, _ = Build(TypeTelegram, raw(TelegramConfig{ChatID: "-1"}), raw(TelegramSecret{BotToken: "123:SECRET"}), Options{TelegramAPI: ts.URL})
	if err := s.Send(context.Background(), msg); err == nil || !strings.Contains(err.Error(), "chat not found") {
		t.Fatalf("got %v", err)
	}
	// transport errors must not leak the bot token (it is part of the URL)
	s, _ = Build(TypeTelegram, raw(TelegramConfig{ChatID: "42"}), raw(TelegramSecret{BotToken: "123:SECRET"}), Options{TelegramAPI: "http://127.0.0.1:1"})
	if err := s.Send(context.Background(), msg); err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("token leaked or no error: %v", err)
	}
}

func TestNtfy(t *testing.T) {
	var got map[string]any
	var auth string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&got)
		if got["topic"] == "denied" {
			http.Error(w, `{"error":"forbidden"}`, 403)
		}
	}))
	defer ts.Close()

	// bundled server: URL and token come from the stack
	s, _ := Build(TypeNtfy, raw(NtfyConfig{Topic: "ironwatch-alerts"}), nil, Options{Bundled: Bundled{NtfyURL: ts.URL, NtfyToken: "tk_bundled"}})
	if err := s.Send(context.Background(), msg); err != nil {
		t.Fatal(err)
	}
	if auth != "Bearer tk_bundled" || got["priority"].(float64) != 5 || got["click"] != msg.Link || got["title"] != msg.Title {
		t.Fatalf("%s %v", auth, got)
	}

	// external server with own token; resolved messages get normal priority
	s, _ = Build(TypeNtfy, raw(NtfyConfig{ServerURL: ts.URL + "/", Topic: "x"}), raw(NtfySecret{Token: "tk_own"}), Options{})
	m := msg
	m.Status = StatusResolved
	if err := s.Send(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	if auth != "Bearer tk_own" || got["priority"].(float64) != 3 || got["tags"].([]any)[0] != "white_check_mark" {
		t.Fatalf("%s %v", auth, got)
	}

	s, _ = Build(TypeNtfy, raw(NtfyConfig{ServerURL: ts.URL, Topic: "denied"}), nil, Options{})
	if err := s.Send(context.Background(), msg); err == nil || !strings.Contains(err.Error(), "403") || strings.Contains(err.Error(), "forbidden") {
		// the test button shows the error: it must not carry the answer of an arbitrary server
		t.Fatalf("got %v", err)
	}
	s, _ = Build(TypeNtfy, raw(NtfyConfig{Topic: "x"}), nil, Options{})
	if err := s.Send(context.Background(), msg); err == nil {
		t.Fatal("bundled server missing must fail")
	}
}

// With the network guard, channels cannot reach loopback or the stack network; the bundled
// ntfy server inside the stack still works.
func TestGuardedChannels(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer ts.Close()
	stack, _ := netguard.ParseSubnets(netguard.DefaultStackSubnet)
	g := netguard.New(stack...)
	o := Options{Dial: g.DialContext, Bundled: Bundled{NtfyURL: ts.URL, NtfyToken: "tk_bundled"}}

	s, _ := Build(TypeWebhook, raw(WebhookConfig{URL: ts.URL}), nil, o)
	if err := s.Send(context.Background(), msg); !errors.Is(err, netguard.ErrBlocked) {
		t.Fatalf("webhook to loopback: %v", err)
	}
	s, _ = Build(TypeNtfy, raw(NtfyConfig{ServerURL: ts.URL, Topic: "x"}), nil, o)
	if err := s.Send(context.Background(), msg); !errors.Is(err, netguard.ErrBlocked) {
		t.Fatalf("ntfy to loopback: %v", err)
	}
	s, _ = Build(TypeNtfy, raw(NtfyConfig{Topic: "x"}), nil, o)
	if err := s.Send(context.Background(), msg); err != nil {
		t.Fatalf("bundled ntfy: %v", err)
	}

	port, _ := fakeSMTP(t, false)
	cfg := EmailConfig{Host: "127.0.0.1", Port: port, Security: "none", From: "a@x.de", To: []string{"b@x.de"}}
	s, _ = Build(TypeEmail, raw(cfg), nil, o)
	if err := s.Send(context.Background(), msg); !errors.Is(err, netguard.ErrBlocked) {
		t.Fatalf("smtp to loopback: %v", err)
	}
	// an administrator's exception
	if err := g.SetAllowed([]string{"127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	s, _ = Build(TypeWebhook, raw(WebhookConfig{URL: ts.URL}), nil, o)
	if err := s.Send(context.Background(), msg); err != nil {
		t.Fatalf("allowed webhook: %v", err)
	}
}

func TestWebhook(t *testing.T) {
	var got map[string]any
	var auth string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&got)
	}))
	defer ts.Close()
	s, _ := Build(TypeWebhook, raw(WebhookConfig{URL: ts.URL}), raw(WebhookSecret{Authorization: "Bearer abc"}), Options{})
	if err := s.Send(context.Background(), msg); err != nil {
		t.Fatal(err)
	}
	if auth != "Bearer abc" || got["severity"] != "critical" || got["status"] != "firing" || got["sentAt"] == nil {
		t.Fatalf("%s %v", auth, got)
	}
}

// fakeSMTP is a minimal SMTP server that records one message.
func fakeSMTP(t *testing.T, offerStartTLS bool) (port int, data <-chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	ch := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		say := func(s string) { _, _ = io.WriteString(conn, s+"\r\n") }
		say("220 fake ESMTP")
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			cmd := strings.ToUpper(strings.TrimSpace(line))
			switch {
			case strings.HasPrefix(cmd, "EHLO"):
				if offerStartTLS {
					say("250-fake\r\n250 STARTTLS")
				} else {
					say("250 fake")
				}
			case strings.HasPrefix(cmd, "MAIL"), strings.HasPrefix(cmd, "RCPT"):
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
				ch <- b.String()
				say("250 queued")
			case cmd == "QUIT":
				say("221 bye")
				return
			default:
				say("502 unsupported")
			}
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, ch
}

func TestEmail(t *testing.T) {
	port, data := fakeSMTP(t, false)
	cfg := EmailConfig{Host: "127.0.0.1", Port: port, Security: "none", From: "alerts@acme.example", To: []string{"ops@acme.example"}}
	s, _ := Build(TypeEmail, raw(cfg), nil, Options{})
	if err := s.Send(context.Background(), msg); err != nil {
		t.Fatal(err)
	}
	mail := <-data
	head, body, _ := strings.Cut(mail, "\r\n\r\n")
	if !strings.Contains(head, `From: "Acme Monitor" <alerts@acme.example>`) || !strings.Contains(head, "X-Priority: 1") {
		t.Fatalf("headers:\n%s", head)
	}
	var subject string
	for _, l := range strings.Split(head, "\r\n") {
		if v, ok := strings.CutPrefix(l, "Subject: "); ok {
			subject, _ = new(mime.WordDecoder).DecodeHeader(v)
		}
	}
	if subject != msg.Title {
		t.Fatalf("subject %q", subject)
	}
	decoded, _ := io.ReadAll(quotedprintable.NewReader(strings.NewReader(body)))
	if !strings.Contains(string(decoded), "Wert: 95 %\r\nSchwelle: 90 %") || !strings.Contains(string(decoded), msg.Link) {
		t.Fatalf("body %q", decoded)
	}
}

func TestEmailRequiresStartTLS(t *testing.T) {
	port, _ := fakeSMTP(t, false)
	cfg := EmailConfig{Host: "127.0.0.1", Port: port, Security: "starttls", From: "a@x.de", To: []string{"b@x.de"}}
	s, _ := Build(TypeEmail, raw(cfg), nil, Options{})
	if err := s.Send(context.Background(), msg); err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("got %v", err)
	}
}

func TestSeverity(t *testing.T) {
	if !(SeverityCritical.Rank() > SeverityWarning.Rank() && SeverityWarning.Rank() > SeverityInfo.Rank()) || Severity("x").Valid() {
		t.Fatal("ranking")
	}
}
