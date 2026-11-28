// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

// Package branding builds the white-label profile served to the web UI.
// It is configured in the web UI (settings + uploaded logos); no product name
// or brand asset may be hard-coded elsewhere.
package branding

import (
	"bytes"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"time"
	"unicode/utf8"
)

// SettingsKey is the key in the settings table.
const SettingsKey = "branding"

// Assets that can be uploaded.
const (
	AssetLogo     = "logo"
	AssetLogoDark = "logo-dark"
	AssetFavicon  = "favicon"
)

// MaxAssetSize limits uploaded logos.
const MaxAssetSize = 512 << 10

type Colors struct {
	Primary string `json:"primary"`
	Accent  string `json:"accent"`
}

// Profile is what the UI receives.
type Profile struct {
	ProductName   string `json:"productName"`
	CompanyName   string `json:"companyName"`
	LogoURL       string `json:"logoUrl"`
	LogoDarkURL   string `json:"logoDarkUrl,omitempty"`
	FaviconURL    string `json:"faviconUrl"`
	Colors        Colors `json:"colors"`
	SupportURL    string `json:"supportUrl,omitempty"`
	ImprintURL    string `json:"imprintUrl,omitempty"`
	PrivacyURL    string `json:"privacyUrl,omitempty"`
	DefaultLocale string `json:"defaultLocale"`
}

// Settings is what admins edit; empty fields fall back to the defaults.
type Settings struct {
	ProductName   string `json:"productName"`
	CompanyName   string `json:"companyName"`
	PrimaryColor  string `json:"primaryColor"`
	AccentColor   string `json:"accentColor"`
	SupportURL    string `json:"supportUrl"`
	ImprintURL    string `json:"imprintUrl"`
	PrivacyURL    string `json:"privacyUrl"`
	DefaultLocale string `json:"defaultLocale"`
}

// Default is the neutral open-source branding.
func Default() Profile {
	return Profile{
		ProductName:   "Ironwatch",
		CompanyName:   "",
		LogoURL:       "/branding/logo.svg",
		FaviconURL:    "/branding/favicon.svg",
		Colors:        Colors{Primary: "#2563eb", Accent: "#0d9488"},
		DefaultLocale: "de",
	}
}

var hexColor = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

// FieldError names the invalid field so the UI can highlight it.
type FieldError struct {
	Field   string
	Message string
}

func (e *FieldError) Error() string { return e.Field + ": " + e.Message }

func (s Settings) Validate(isSupportedLocale func(string) bool) error {
	if utf8.RuneCountInString(s.ProductName) > 60 {
		return &FieldError{"productName", "max 60 characters"}
	}
	if utf8.RuneCountInString(s.CompanyName) > 100 {
		return &FieldError{"companyName", "max 100 characters"}
	}
	for field, c := range map[string]string{"primaryColor": s.PrimaryColor, "accentColor": s.AccentColor} {
		if c != "" && !hexColor.MatchString(c) {
			return &FieldError{field, "must be #rrggbb"}
		}
	}
	for field, u := range map[string]string{"supportUrl": s.SupportURL, "imprintUrl": s.ImprintURL, "privacyUrl": s.PrivacyURL} {
		if u == "" {
			continue
		}
		p, err := url.Parse(u)
		if err != nil || (p.Scheme != "https" && p.Scheme != "http") || p.Host == "" {
			return &FieldError{field, "must be an absolute http(s) URL"}
		}
	}
	if s.DefaultLocale != "" && !isSupportedLocale(s.DefaultLocale) {
		return &FieldError{"defaultLocale", "unsupported language"}
	}
	return nil
}

// Effective merges stored settings and uploaded assets into the profile.
// assets maps asset name to its last update (used for cache busting).
func Effective(s Settings, assets map[string]time.Time) Profile {
	p := Default()
	set := func(dst *string, v string) {
		if v != "" {
			*dst = v
		}
	}
	set(&p.ProductName, s.ProductName)
	set(&p.CompanyName, s.CompanyName)
	set(&p.Colors.Primary, s.PrimaryColor)
	set(&p.Colors.Accent, s.AccentColor)
	set(&p.SupportURL, s.SupportURL)
	set(&p.ImprintURL, s.ImprintURL)
	set(&p.PrivacyURL, s.PrivacyURL)
	set(&p.DefaultLocale, s.DefaultLocale)

	assetURL := func(name string) string {
		return "/api/v1/branding/" + name + "?v=" + strconv.FormatInt(assets[name].Unix(), 10)
	}
	if _, ok := assets[AssetLogo]; ok {
		p.LogoURL = assetURL(AssetLogo)
		p.FaviconURL = p.LogoURL // the logo doubles as favicon unless one is uploaded
	}
	if _, ok := assets[AssetLogoDark]; ok {
		p.LogoDarkURL = assetURL(AssetLogoDark)
	}
	if _, ok := assets[AssetFavicon]; ok {
		p.FaviconURL = assetURL(AssetFavicon)
	}
	return p
}

// IsAsset reports whether name is an uploadable asset.
func IsAsset(name string) bool {
	return name == AssetLogo || name == AssetLogoDark || name == AssetFavicon
}

// DetectImage returns the content type of an uploaded image or an error if it
// is not an allowed format (SVG, PNG, WebP; ICO for the favicon).
func DetectImage(name string, data []byte) (string, error) {
	if len(data) == 0 {
		return "", fmt.Errorf("empty file")
	}
	if len(data) > MaxAssetSize {
		return "", fmt.Errorf("file larger than %d KB", MaxAssetSize>>10)
	}
	head := bytes.TrimSpace(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")))
	if bytes.HasPrefix(head, []byte("<")) && bytes.Contains(head[:min(len(head), 4096)], []byte("<svg")) {
		return "image/svg+xml", nil
	}
	ct := http.DetectContentType(data)
	switch ct {
	case "image/png", "image/webp":
		return ct, nil
	case "image/x-icon", "image/vnd.microsoft.icon":
		if name == AssetFavicon {
			return "image/x-icon", nil
		}
	}
	return "", fmt.Errorf("unsupported image type %s (allowed: SVG, PNG, WebP)", ct)
}
