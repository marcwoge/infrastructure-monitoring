// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package notify

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSecretRetargeted(t *testing.T) {
	mail := func(host string, port int, sec string) any {
		return EmailConfig{Host: host, Port: port, Security: sec, From: "a@x.de", To: []string{"b@x.de"}}
	}
	pw := EmailSecret{Password: "pw"}
	for _, c := range []struct {
		name                    string
		typ                     string
		oldCfg, newCfg, st, inc any
		want                    string
	}{
		{"mail unchanged", TypeEmail, mail("m", 587, "starttls"), mail("m", 587, "starttls"), pw, nil, ""},
		{"mail host", TypeEmail, mail("m", 587, "starttls"), mail("evil", 587, "starttls"), pw, nil, "secret.password"},
		{"mail host case", TypeEmail, mail("M", 587, "starttls"), mail("m", 587, "starttls"), pw, nil, ""},
		{"mail port", TypeEmail, mail("m", 587, "starttls"), mail("m", 25, "starttls"), pw, nil, "secret.password"},
		{"mail plain", TypeEmail, mail("m", 587, "starttls"), mail("m", 587, "none"), pw, nil, "secret.password"},
		{"mail re-entered", TypeEmail, mail("m", 587, "starttls"), mail("evil", 587, "starttls"), pw, pw, ""},
		{"mail no password", TypeEmail, mail("m", 587, "starttls"), mail("evil", 587, "starttls"), nil, nil, ""},
		{"ntfy server", TypeNtfy, NtfyConfig{ServerURL: "https://a", Topic: "t"}, NtfyConfig{ServerURL: "https://b", Topic: "t"}, NtfySecret{Token: "x"}, nil, "secret.token"},
		{"ntfy bundled", TypeNtfy, NtfyConfig{ServerURL: "https://a", Topic: "t"}, NtfyConfig{Topic: "t"}, NtfySecret{Token: "x"}, nil, ""},
		{"ntfy topic", TypeNtfy, NtfyConfig{ServerURL: "https://a", Topic: "t"}, NtfyConfig{ServerURL: "https://a", Topic: "u"}, NtfySecret{Token: "x"}, nil, ""},
		{"webhook new url", TypeWebhook, WebhookConfig{}, WebhookConfig{}, WebhookSecret{URL: "https://a/x", Authorization: "B"}, WebhookSecret{URL: "https://evil/x"}, "secret.authorization"},
		{"webhook same url", TypeWebhook, WebhookConfig{}, WebhookConfig{}, WebhookSecret{URL: "https://a/x", Authorization: "B"}, WebhookSecret{URL: "https://a/x"}, ""},
		{"webhook keep url", TypeWebhook, WebhookConfig{}, WebhookConfig{}, WebhookSecret{URL: "https://a/x", Authorization: "B"}, nil, ""},
		{"webhook legacy url", TypeWebhook, WebhookConfig{URL: "https://a/x"}, WebhookConfig{}, WebhookSecret{Authorization: "B"}, WebhookSecret{URL: "https://evil"}, "secret.authorization"},
		{"webhook both new", TypeWebhook, WebhookConfig{}, WebhookConfig{}, WebhookSecret{URL: "https://a/x", Authorization: "B"}, WebhookSecret{URL: "https://evil", Authorization: "C"}, ""},
		{"telegram", TypeTelegram, TelegramConfig{ChatID: "1"}, TelegramConfig{ChatID: "2"}, TelegramSecret{BotToken: "x"}, nil, ""},
	} {
		var st, inc []byte
		if c.st != nil {
			st = raw(c.st)
		}
		if c.inc != nil {
			inc = raw(c.inc)
		}
		if got := SecretRetargeted(c.typ, raw(c.oldCfg), raw(c.newCfg), st, inc); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestWebhookURLSecret(t *testing.T) {
	var path, auth string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, auth = r.URL.Path, r.Header.Get("Authorization")
	}))
	defer ts.Close()
	// the URL from the secret wins over a (legacy) URL in the config
	s, _ := Build(TypeWebhook, raw(WebhookConfig{URL: "http://127.0.0.1:1/old"}), raw(WebhookSecret{URL: ts.URL + "/T/B/token", Authorization: "Bearer x"}), Options{})
	if err := s.Send(context.Background(), msg); err != nil || path != "/T/B/token" || auth != "Bearer x" {
		t.Fatalf("%v %q %q", err, path, auth)
	}
	if err := Validate(TypeWebhook, raw(WebhookConfig{URLHint: "https://x/…"}), raw(WebhookSecret{URL: "https://hooks.example/x"}), true); err != nil {
		t.Fatal(err)
	}
	var fe *FieldError
	if err := Validate(TypeWebhook, raw(WebhookConfig{}), nil, true); !errors.As(err, &fe) || fe.Field != "secret.url" {
		t.Fatalf("missing URL: %v", err)
	}
	if err := Validate(TypeWebhook, nil, raw(WebhookSecret{URL: "file:///etc/passwd"}), true); !errors.As(err, &fe) || fe.Field != "secret.url" {
		t.Fatalf("bad URL: %v", err)
	}
}

func TestMaskURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://hooks.slack.com/services/T0/B0/xyz":            "https://hooks.slack.com/…",
		"https://user:pw@discord.com/api/webhooks/1/tok?wait=1": "https://discord.com/…",
		"not a url": "…",
		"":          "…",
	} {
		if got := MaskURL(in); got != want {
			t.Errorf("MaskURL(%q) = %q, want %q", in, got, want)
		}
	}
}
