// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package branding

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

func supported(l string) bool { return l == "de" || l == "en" }

func TestEffectiveDefaults(t *testing.T) {
	if p := Effective(Settings{}, nil); p != Default() {
		t.Fatalf("got %+v", p)
	}
}

// The minimal white-label case: a product name and an uploaded logo.
func TestEffectiveNameAndLogo(t *testing.T) {
	ts := time.Unix(1700000000, 0)
	p := Effective(Settings{ProductName: "Acme Monitor"}, map[string]time.Time{AssetLogo: ts})
	if p.ProductName != "Acme Monitor" {
		t.Fatal(p.ProductName)
	}
	want := "/api/v1/branding/logo?v=1700000000"
	if p.LogoURL != want || p.FaviconURL != want {
		t.Fatalf("logo/favicon %q %q", p.LogoURL, p.FaviconURL)
	}
	if p.Colors != Default().Colors {
		t.Fatal("colors must stay default")
	}
}

func TestEffectiveAllFields(t *testing.T) {
	ts := time.Unix(1, 0)
	p := Effective(Settings{
		PrimaryColor: "#111111", AccentColor: "#222222", ImprintURL: "https://x.example/i", DefaultLocale: "en",
	}, map[string]time.Time{AssetLogo: ts, AssetLogoDark: ts, AssetFavicon: ts})
	if p.Colors.Primary != "#111111" || p.Colors.Accent != "#222222" || p.ImprintURL == "" || p.DefaultLocale != "en" {
		t.Fatalf("%+v", p)
	}
	if !strings.Contains(p.FaviconURL, "/favicon") || !strings.Contains(p.LogoDarkURL, "/logo-dark") {
		t.Fatalf("%+v", p)
	}
}

func TestValidate(t *testing.T) {
	if err := (Settings{}).Validate(supported); err != nil {
		t.Fatal(err)
	}
	cases := map[string]Settings{
		"productName":   {ProductName: strings.Repeat("x", 61)},
		"primaryColor":  {PrimaryColor: "blue"},
		"imprintUrl":    {ImprintURL: "javascript:alert(1)"},
		"defaultLocale": {DefaultLocale: "fr"},
	}
	for field, s := range cases {
		err := s.Validate(supported)
		var fe *FieldError
		if !errors.As(err, &fe) || fe.Field != field {
			t.Errorf("%s: got %v", field, err)
		}
	}
}

func TestDetectImage(t *testing.T) {
	png, _ := base64.StdEncoding.DecodeString("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==")
	ico := append([]byte{0, 0, 1, 0, 1, 0}, make([]byte, 40)...)

	ok := []struct {
		name, want string
		data       []byte
	}{
		{AssetLogo, "image/svg+xml", []byte(`<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"/>`)},
		{AssetLogo, "image/png", png},
		{AssetFavicon, "image/x-icon", ico},
	}
	for _, c := range ok {
		if got, err := DetectImage(c.name, c.data); err != nil || got != c.want {
			t.Errorf("%s: got %q %v", c.want, got, err)
		}
	}
	bad := map[string][]byte{
		"empty":       {},
		"html":        []byte("<html><script>alert(1)</script></html>"),
		"ico as logo": ico,
		"too large":   append([]byte("<svg>"), make([]byte, MaxAssetSize)...),
	}
	for name, data := range bad {
		if _, err := DetectImage(AssetLogo, data); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}
