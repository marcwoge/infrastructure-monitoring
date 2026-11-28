// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package notify

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ---------- e-mail ----------

type EmailConfig struct {
	Host     string   `json:"host"`
	Port     int      `json:"port"`
	Security string   `json:"security"` // starttls | tls | none
	Username string   `json:"username"`
	From     string   `json:"from"`
	To       []string `json:"to"`
}

type EmailSecret struct {
	Password string `json:"password"`
}

func (c EmailConfig) validate() error {
	if strings.TrimSpace(c.Host) == "" {
		return fieldErr("config.host", "required")
	}
	if c.Port < 1 || c.Port > 65535 {
		return fieldErr("config.port", "1-65535")
	}
	if c.Security != "starttls" && c.Security != "tls" && c.Security != "none" {
		return fieldErr("config.security", "starttls, tls or none")
	}
	if _, err := mail.ParseAddress(c.From); err != nil {
		return fieldErr("config.from", "invalid address")
	}
	if len(c.To) == 0 {
		return fieldErr("config.to", "required")
	}
	for _, t := range c.To {
		if _, err := mail.ParseAddress(t); err != nil {
			return fieldErr("config.to", "invalid address: "+t)
		}
	}
	return nil
}

type emailSender struct {
	cfg    EmailConfig
	secret EmailSecret
	now    func() time.Time
	dial   func(ctx context.Context, network, addr string) (net.Conn, error)
}

// tcpDialer dials directly or through the guard set in Options.Dial.
type tcpDialer struct {
	d    *net.Dialer
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (t tcpDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if t.dial != nil {
		ctx, cancel := context.WithTimeout(ctx, t.d.Timeout)
		defer cancel()
		return t.dial(ctx, network, addr)
	}
	return t.d.DialContext(ctx, network, addr)
}

func (s *emailSender) Send(ctx context.Context, m Message) error {
	addr := net.JoinHostPort(s.cfg.Host, strconv.Itoa(s.cfg.Port))
	dialer := tcpDialer{d: &net.Dialer{Timeout: 10 * time.Second}, dial: s.dial}
	tlsCfg := &tls.Config{ServerName: s.cfg.Host, MinVersion: tls.VersionTLS12}

	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err == nil && s.cfg.Security == "tls" {
		tc := tls.Client(conn, tlsCfg)
		hctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err = tc.HandshakeContext(hctx)
		cancel()
		if err != nil {
			conn.Close()
		}
		conn = tc
	}
	if err != nil {
		return fmt.Errorf("smtp connect: %w", err)
	}
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	c, err := smtp.NewClient(conn, s.cfg.Host)
	if err != nil {
		conn.Close()
		return fmt.Errorf("smtp: %w", err)
	}
	defer c.Close()

	if s.cfg.Security == "starttls" {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return fmt.Errorf("smtp: server does not offer STARTTLS")
		}
		if err := c.StartTLS(tlsCfg); err != nil {
			return fmt.Errorf("smtp starttls: %w", err)
		}
	}
	if s.cfg.Username != "" {
		// net/smtp refuses PLAIN auth over unencrypted connections (except localhost)
		if err := c.Auth(smtp.PlainAuth("", s.cfg.Username, s.secret.Password, s.cfg.Host)); err != nil {
			return fmt.Errorf("smtp auth: %w", err)
		}
	}
	from, _ := mail.ParseAddress(s.cfg.From)
	if err := c.Mail(from.Address); err != nil {
		return fmt.Errorf("smtp mail from: %w", err)
	}
	for _, t := range s.cfg.To {
		to, _ := mail.ParseAddress(t)
		if err := c.Rcpt(to.Address); err != nil {
			return fmt.Errorf("smtp rcpt %s: %w", to.Address, err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("smtp data: %w", err)
	}
	if _, err := w.Write(s.render(m)); err != nil {
		return fmt.Errorf("smtp write: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("smtp data: %w", err)
	}
	return c.Quit()
}

func (s *emailSender) render(m Message) []byte {
	now := time.Now
	if s.now != nil {
		now = s.now
	}
	from, _ := mail.ParseAddress(s.cfg.From)
	if from.Name == "" {
		from.Name = m.Product
	}
	id := make([]byte, 12)
	_, _ = rand.Read(id)
	domain := "ironwatch.local"
	if at := strings.LastIndex(from.Address, "@"); at >= 0 {
		domain = from.Address[at+1:]
	}

	var b bytes.Buffer
	h := func(k, v string) { fmt.Fprintf(&b, "%s: %s\r\n", k, v) }
	h("From", from.String())
	h("To", strings.Join(s.cfg.To, ", "))
	h("Subject", mime.QEncoding.Encode("utf-8", m.Title))
	h("Date", now().Format(time.RFC1123Z))
	h("Message-ID", "<"+hex.EncodeToString(id)+"@"+domain+">")
	h("MIME-Version", "1.0")
	if p := map[Severity]string{SeverityCritical: "1", SeverityWarning: "2"}[m.Severity]; p != "" && m.Status != StatusResolved && m.Status != StatusDigest {
		h("X-Priority", p)
	}
	body := m.Body
	if m.Link != "" {
		body += "\n\n" + m.Link
	}
	text := func() {
		qp := quotedprintable.NewWriter(&b)
		_, _ = qp.Write([]byte(strings.ReplaceAll(body, "\n", "\r\n")))
		_ = qp.Close()
	}
	if len(m.Attachments) == 0 {
		h("Content-Type", "text/plain; charset=utf-8")
		h("Content-Transfer-Encoding", "quoted-printable")
		b.WriteString("\r\n")
		text()
		return b.Bytes()
	}
	boundary := "iw-" + hex.EncodeToString(id)
	h("Content-Type", `multipart/mixed; boundary="`+boundary+`"`)
	b.WriteString("\r\n--" + boundary + "\r\n")
	b.WriteString("Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
	text()
	for _, a := range m.Attachments {
		name := mime.QEncoding.Encode("utf-8", a.Name)
		b.WriteString("\r\n--" + boundary + "\r\n")
		fmt.Fprintf(&b, "Content-Type: %s; name=\"%s\"\r\n", a.ContentType, name)
		b.WriteString("Content-Transfer-Encoding: base64\r\n")
		fmt.Fprintf(&b, "Content-Disposition: attachment; filename=\"%s\"\r\n\r\n", name)
		enc := base64.StdEncoding.EncodeToString(a.Data)
		for len(enc) > 76 {
			b.WriteString(enc[:76] + "\r\n")
			enc = enc[76:]
		}
		b.WriteString(enc + "\r\n")
	}
	b.WriteString("--" + boundary + "--\r\n")
	return b.Bytes()
}

// ---------- Telegram ----------

type TelegramConfig struct {
	ChatID string `json:"chatId"`
}

type TelegramSecret struct {
	BotToken string `json:"botToken"`
}

var telegramChat = regexp.MustCompile(`^(-?\d{1,20}|@[A-Za-z][A-Za-z0-9_]{4,31})$`)

func (c TelegramConfig) validate() error {
	if !telegramChat.MatchString(c.ChatID) {
		return fieldErr("config.chatId", "numeric chat ID or @channel")
	}
	return nil
}

type telegramSender struct {
	cfg    TelegramConfig
	secret TelegramSecret
	client *http.Client
	api    string
}

func (s *telegramSender) Send(ctx context.Context, m Message) error {
	api := s.api
	if api == "" {
		api = "https://api.telegram.org"
	}
	text := "<b>" + html.EscapeString(m.Title) + "</b>\n\n" + html.EscapeString(m.Body)
	if m.Link != "" {
		text += "\n\n<a href=\"" + html.EscapeString(m.Link) + "\">" + html.EscapeString(m.Link) + "</a>"
	}
	payload, _ := json.Marshal(map[string]any{
		"chat_id": s.cfg.ChatID, "text": text, "parse_mode": "HTML",
		"link_preview_options": map[string]bool{"is_disabled": true},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, api+"/bot"+s.secret.BotToken+"/sendMessage", bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("telegram: invalid request")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return cleanErr("telegram", err)
	}
	defer resp.Body.Close()
	var r struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&r)
	if !r.OK {
		return fmt.Errorf("telegram: HTTP %d: %s", resp.StatusCode, r.Description)
	}
	return nil
}

// ---------- ntfy ----------

type NtfyConfig struct {
	// ServerURL empty = the ntfy server bundled with the stack.
	ServerURL string `json:"serverUrl"`
	Topic     string `json:"topic"`
}

type NtfySecret struct {
	Token string `json:"token"`
}

var ntfyTopic = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

func (c NtfyConfig) validate() error {
	if err := validHTTPURL("config.serverUrl", c.ServerURL, false); err != nil {
		return err
	}
	if !ntfyTopic.MatchString(c.Topic) {
		return fieldErr("config.topic", "1-64 characters: A-Z a-z 0-9 _ -")
	}
	return nil
}

type ntfySender struct {
	cfg           NtfyConfig
	secret        NtfySecret
	client        *http.Client
	bundledClient *http.Client
	bundled       Bundled
}

func (s *ntfySender) Send(ctx context.Context, m Message) error {
	server, token, client := strings.TrimRight(s.cfg.ServerURL, "/"), s.secret.Token, s.client
	if server == "" {
		server, token, client = s.bundled.NtfyURL, s.bundled.NtfyToken, s.bundledClient
		if server == "" {
			return fmt.Errorf("ntfy: bundled server not available")
		}
	}
	priority := map[Severity]int{SeverityCritical: 5, SeverityWarning: 4, SeverityInfo: 3}[m.Severity]
	tag := map[Severity]string{SeverityCritical: "rotating_light", SeverityWarning: "warning", SeverityInfo: "information_source"}[m.Severity]
	if m.Status == StatusResolved {
		priority, tag = 3, "white_check_mark"
	}
	if m.Status == StatusDigest {
		priority, tag = 3, "clipboard"
	}
	body := map[string]any{
		"topic": s.cfg.Topic, "title": m.Title, "message": m.Body,
		"priority": priority, "tags": []string{tag},
	}
	if m.Link != "" {
		body["click"] = m.Link
	}
	payload, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, server, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("ntfy: invalid server URL")
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return cleanErr("ntfy", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	// only the status: the body of an arbitrary server must not end up in the UI (test button)
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("ntfy: HTTP %d", resp.StatusCode)
	}
	return nil
}

// ---------- webhook ----------

type WebhookConfig struct {
	// URL is only read from channels stored by versions up to 0.1.20; the URL is a secret
	// now (WebhookSecret.URL): Slack, Teams and Discord put the token into the path.
	URL string `json:"url,omitempty"`
	// URLHint is the masked URL shown in the UI (scheme and host, see MaskURL).
	URLHint string `json:"urlHint,omitempty"`
}

type WebhookSecret struct {
	URL string `json:"url,omitempty"`
	// Authorization is sent as Authorization header, e.g. "Bearer …".
	Authorization string `json:"authorization,omitempty"`
}

// url returns the target: from the secret, or from the config of a not yet migrated channel.
func (s *webhookSender) url() string {
	if s.secret.URL != "" {
		return s.secret.URL
	}
	return s.cfg.URL
}

// MaskURL shows only scheme and host of a URL ("https://hooks.slack.com/…"): path, query and
// user info of webhook URLs carry the token.
func MaskURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "…"
	}
	return u.Scheme + "://" + u.Host + "/…"
}

type webhookSender struct {
	cfg    WebhookConfig
	secret WebhookSecret
	client *http.Client
	now    func() time.Time
}

func (s *webhookSender) Send(ctx context.Context, m Message) error {
	now := time.Now
	if s.now != nil {
		now = s.now
	}
	payload, _ := json.Marshal(struct {
		Message
		SentAt time.Time `json:"sentAt"`
	}{m, now().UTC()})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url(), bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("webhook: invalid URL")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "ironwatch-notify")
	if s.secret.Authorization != "" {
		req.Header.Set("Authorization", s.secret.Authorization)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return cleanErr("webhook", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("webhook: HTTP %d", resp.StatusCode)
	}
	return nil
}
