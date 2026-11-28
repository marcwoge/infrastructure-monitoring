// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package reports

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"strings"
	"testing"
	"time"

	"ironwatch/internal/branding"
	"ironwatch/internal/store"
)

func pngLogo(t *testing.T) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, 40, 20))
	for x := 0; x < 40; x++ {
		img.Set(x, 10, color.NRGBA{R: 200, A: 128}) // semi-transparent: flattened onto white
	}
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestRenderPDF(t *testing.T) {
	in := baseInput()
	// enough incidents for several pages
	for d := 1; d <= 28; d++ {
		for h := 0; h < 4; h++ {
			in.Alerts = append(in.Alerts, outage("check_failed", "", "Website", at(d, h*6, 0), ptr(at(d, h*6, 7))))
		}
	}
	in.Windows = []store.MaintenanceWindow{{Tenant: "acme", Site: "hq", StartsAt: at(10, 0, 0), EndsAt: at(10, 4, 0), Reason: "Patch day – Änderung"}}
	r := Compute(in)
	brand := Brand{Profile: branding.Effective(branding.Settings{ProductName: "Acme Monitor", CompanyName: "Acme IT GmbH", PrimaryColor: "#aa0000"}, nil), Logo: pngLogo(t)}
	now := time.Date(2026, 11, 1, 6, 0, 0, 0, berlin)
	for _, locale := range Locales {
		pdf, err := RenderPDF([]Report{r, Compute(baseInput())}, brand, locale, berlin, now)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.HasPrefix(pdf, []byte("%PDF-")) || !bytes.Contains(pdf, []byte("%%EOF")) {
			t.Fatalf("%s: not a PDF", locale)
		}
	}

	// an SVG logo cannot be embedded: the PDF is rendered with the product name only
	brand.Logo = []byte(`<svg xmlns="http://www.w3.org/2000/svg"/>`)
	if _, err := RenderPDF(nil, brand, "de", berlin, now); err != nil {
		t.Fatal(err)
	}
	if decodeLogo(brand.Logo) != nil || decodeLogo(pngLogo(t)) == nil {
		t.Fatal("logo decoding")
	}
}

func TestMailMessage(t *testing.T) {
	in := baseInput()
	in.Alerts = []store.Alert{outage("host_down", "srv-a", "", at(2, 0, 0), ptr(at(2, 1, 0)))}
	r := Compute(in)
	brand := Brand{Profile: branding.Effective(branding.Settings{ProductName: "Acme Monitor"}, nil)}
	m := MailMessage(r, brand, "de", berlin, "https://monitor.example/")
	if m.Title != "Acme – Verfügbarkeitsbericht Oktober 2026" || m.Link != "https://monitor.example/#/reports" || m.Product != "Acme Monitor" {
		t.Fatalf("message: %+v", m)
	}
	for _, want := range []string{"01.10.2026 – 31.10.2026", "SLA-Ziel 99,9 %", "SLA erfüllt", "Störungen: 1, Ausfallzeit: 1 h"} {
		if !strings.Contains(m.Body, want) {
			t.Fatalf("body misses %q:\n%s", want, m.Body)
		}
	}
	if f := FileName("acme", octFrom, octTo, berlin); f != "availability-acme-2026-10-01-2026-10-31.pdf" {
		t.Fatalf("file name %q", f)
	}
}
