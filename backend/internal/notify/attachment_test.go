// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package notify

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"strings"
	"testing"
)

func TestEmailWithAttachment(t *testing.T) {
	port, data := fakeSMTP(t, false)
	cfg := EmailConfig{Host: "127.0.0.1", Port: port, Security: "none", From: "reports@acme.example", To: []string{"ops@acme.example"}}
	conf, err := WithEmailRecipients(raw(cfg), []string{"boss@customer.example", "it@customer.example"})
	if err != nil {
		t.Fatal(err)
	}
	s, _ := Build(TypeEmail, conf, nil, Options{})
	pdf := bytes.Repeat([]byte("%PDF-1.4 report "), 40)
	m := Message{Status: StatusDigest, Severity: SeverityInfo, Product: "Acme Monitor", Title: "Verfügbarkeitsbericht Oktober",
		Body: "Guten Tag,\nanbei der Bericht.", Attachments: []Attachment{{Name: "bericht-oktober.pdf", ContentType: "application/pdf", Data: pdf}}}
	if err := s.Send(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	msg, err := mail.ReadMessage(strings.NewReader(<-data))
	if err != nil {
		t.Fatal(err)
	}
	if to := msg.Header.Get("To"); to != "boss@customer.example, it@customer.example" {
		t.Fatalf("recipients %q", to)
	}
	mt, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil || mt != "multipart/mixed" {
		t.Fatalf("content type %q %v", mt, err)
	}
	r := multipart.NewReader(msg.Body, params["boundary"])
	text, err := r.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(text) // the multipart reader decodes quoted-printable
	if !strings.Contains(string(body), "anbei der Bericht.") {
		t.Fatalf("text part %q", body)
	}
	att, err := r.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	if att.FileName() != "bericht-oktober.pdf" || !strings.HasPrefix(att.Header.Get("Content-Type"), "application/pdf") {
		t.Fatalf("attachment headers %v", att.Header)
	}
	enc, _ := io.ReadAll(att)
	got, err := decodeBase64Lines(enc)
	if err != nil || !bytes.Equal(got, pdf) {
		t.Fatalf("attachment content differs: %v", err)
	}

	// recipients are validated like a channel's own
	if _, err := WithEmailRecipients(raw(cfg), []string{"not an address"}); err == nil {
		t.Fatal("invalid recipient accepted")
	}
	if _, err := WithEmailRecipients(json.RawMessage(`{`), []string{"a@b.de"}); err == nil {
		t.Fatal("invalid config accepted")
	}
}

func decodeBase64Lines(b []byte) ([]byte, error) {
	return base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(b)), ""))
}
