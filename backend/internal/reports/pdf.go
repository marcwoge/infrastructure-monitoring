// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package reports

import (
	"bytes"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	_ "image/png" // logo formats
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/signintech/gopdf"
	"golang.org/x/image/font/gofont/gobold"
	"golang.org/x/image/font/gofont/goregular"
	_ "golang.org/x/image/webp" // logo formats

	"ironwatch/internal/branding"
)

// Brand is the white-label look of the PDF.
type Brand struct {
	Profile branding.Profile
	// Logo is the uploaded logo (PNG or WebP are embedded; SVG cannot be and is replaced by the product name).
	Logo []byte
}

// A4 portrait in millimetres.
const (
	pageW    = 210.0
	pageH    = 297.0
	margin   = 15.0
	bottom   = pageH - 18
	contentW = pageW - 2*margin
)

type rgb struct{ r, g, b uint8 }

func parseColor(hex string, fallback rgb) rgb {
	if len(hex) != 7 || hex[0] != '#' {
		return fallback
	}
	v, err := strconv.ParseUint(hex[1:], 16, 32)
	if err != nil {
		return fallback
	}
	return rgb{uint8(v >> 16), uint8(v >> 8), uint8(v)}
}

var (
	colText    = rgb{31, 41, 55}
	colMuted   = rgb{107, 114, 128}
	colLine    = rgb{209, 213, 219}
	colStripe  = rgb{243, 244, 246}
	colOK      = rgb{22, 163, 74}
	colBad     = rgb{220, 38, 38}
	colNeutral = rgb{156, 163, 175}
)

type pdfDoc struct {
	pdf     *gopdf.GoPdf
	locale  string
	loc     *time.Location
	brand   Brand
	primary rgb
	accent  rgb
	logo    image.Image
	y       float64
	page    int
	err     error
}

// RenderPDF renders the reports (one section per tenant) as PDF.
func RenderPDF(list []Report, brand Brand, locale string, loc *time.Location, now time.Time) ([]byte, error) {
	if loc == nil {
		loc = time.UTC
	}
	d := &pdfDoc{pdf: &gopdf.GoPdf{}, locale: locale, loc: loc, brand: brand,
		primary: parseColor(brand.Profile.Colors.Primary, rgb{37, 99, 235}),
		accent:  parseColor(brand.Profile.Colors.Accent, rgb{13, 148, 136})}
	d.logo = decodeLogo(brand.Logo)
	d.pdf.Start(gopdf.Config{PageSize: *gopdf.PageSizeA4, Unit: gopdf.UnitMM})
	d.pdf.SetInfo(gopdf.PdfInfo{Title: tr(locale, "title"), Author: brand.Profile.CompanyName, Creator: brand.Profile.ProductName,
		CreationDate: now})
	if err := d.pdf.AddTTFFontData("regular", goregular.TTF); err != nil {
		return nil, err
	}
	if err := d.pdf.AddTTFFontData("bold", gobold.TTF); err != nil {
		return nil, err
	}
	d.pdf.AddFooter(d.footer)
	if len(list) == 0 {
		d.newPage()
		d.text(margin, d.y, 10, false, colMuted, tr(locale, "none"))
	}
	for _, r := range list {
		d.newPage()
		d.report(r, now)
	}
	if d.err != nil {
		return nil, d.err
	}
	var buf bytes.Buffer
	if _, err := d.pdf.WriteTo(&buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// decodeLogo returns the logo on a white background (transparency is flattened), nil if it cannot be embedded.
func decodeLogo(data []byte) image.Image {
	if len(data) == 0 {
		return nil
	}
	img, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return nil
	}
	b := img.Bounds()
	if b.Dx() == 0 || b.Dy() == 0 || b.Dx() > 4096 || b.Dy() > 4096 {
		return nil
	}
	out := image.NewRGBA(image.Rect(0, 0, b.Dx(), b.Dy()))
	draw.Draw(out, out.Bounds(), &image.Uniform{color.White}, image.Point{}, draw.Src)
	draw.Draw(out, out.Bounds(), img, b.Min, draw.Over)
	return out
}

func (d *pdfDoc) fail(err error) {
	if err != nil && d.err == nil {
		d.err = err
	}
}

func (d *pdfDoc) setFont(size float64, bold bool) {
	family := "regular"
	if bold {
		family = "bold"
	}
	d.fail(d.pdf.SetFont(family, "", size))
}

func (d *pdfDoc) color(c rgb) { d.pdf.SetTextColor(c.r, c.g, c.b) }

func (d *pdfDoc) fill(c rgb) { d.pdf.SetFillColor(c.r, c.g, c.b) }

// fit shortens s with an ellipsis to the width w (current font).
func (d *pdfDoc) fit(s string, w float64) string {
	if tw, err := d.pdf.MeasureTextWidth(s); err != nil || tw <= w {
		return s
	}
	r := []rune(s)
	for len(r) > 0 {
		r = r[:len(r)-1]
		if tw, err := d.pdf.MeasureTextWidth(string(r) + "…"); err == nil && tw <= w {
			break
		}
	}
	return string(r) + "…"
}

// cell writes text into a box of width w and height h at (x, y) (top left).
func (d *pdfDoc) cell(x, y, w, h, size float64, bold bool, c rgb, align int, s string) {
	d.setFont(size, bold)
	d.color(c)
	d.pdf.SetXY(x, y)
	d.fail(d.pdf.CellWithOption(&gopdf.Rect{W: w, H: h}, d.fit(s, w-1), gopdf.CellOption{Align: align | gopdf.Middle}))
}

func (d *pdfDoc) text(x, y, size float64, bold bool, c rgb, s string) {
	d.cell(x, y, contentW-(x-margin), size*0.5, size, bold, c, gopdf.Left, s)
}

func (d *pdfDoc) rect(x, y, w, h float64, c rgb) {
	d.fill(c)
	d.pdf.RectFromUpperLeftWithStyle(x, y, w, h, "F")
}

func (d *pdfDoc) newPage() {
	d.pdf.AddPage()
	d.page++
	d.header()
}

func (d *pdfDoc) header() {
	p := d.brand.Profile
	d.rect(0, 0, pageW, 3, d.primary)
	y := 9.0
	textX := margin
	if d.logo != nil {
		b := d.logo.Bounds()
		h := 10.0
		w := math.Min(h*float64(b.Dx())/float64(b.Dy()), 50)
		h = w * float64(b.Dy()) / float64(b.Dx())
		d.fail(d.pdf.ImageFrom(d.logo, margin, y, &gopdf.Rect{W: w, H: h}))
		textX = margin + w + 4
	}
	d.cell(textX, y, 90, 5, 12, true, colText, gopdf.Left, p.ProductName)
	if p.CompanyName != "" {
		d.cell(textX, y+5, 90, 4, 8, false, colMuted, gopdf.Left, p.CompanyName)
	}
	d.cell(pageW-margin-80, y, 80, 5, 9, false, colMuted, gopdf.Right, tr(d.locale, "title"))
	d.pdf.SetStrokeColor(colLine.r, colLine.g, colLine.b)
	d.pdf.SetLineWidth(0.2)
	d.pdf.Line(margin, 22, pageW-margin, 22)
	d.y = 27
}

func (d *pdfDoc) footer() {
	d.pdf.SetStrokeColor(colLine.r, colLine.g, colLine.b)
	d.pdf.SetLineWidth(0.2)
	d.pdf.Line(margin, pageH-13, pageW-margin, pageH-13)
	left := d.brand.Profile.ProductName
	if c := d.brand.Profile.CompanyName; c != "" {
		left = c + " · " + left
	}
	d.cell(margin, pageH-12, 120, 5, 7.5, false, colMuted, gopdf.Left, left)
	d.cell(pageW-margin-40, pageH-12, 40, 5, 7.5, false, colMuted, gopdf.Right, fmt.Sprintf(tr(d.locale, "page"), d.page+1))
}

// need starts a new page when h millimetres do not fit anymore; it reports whether it did.
func (d *pdfDoc) need(h float64) bool {
	if d.y+h <= bottom {
		return false
	}
	d.newPage()
	return true
}

func (d *pdfDoc) report(r Report, now time.Time) {
	l := d.locale
	d.cell(margin, d.y, contentW, 9, 18, true, colText, gopdf.Left, r.Name)
	d.y += 9
	d.cell(margin, d.y, contentW, 5, 10, false, colMuted, gopdf.Left,
		tr(l, "period")+": "+FormatPeriod(l, r.From, r.To, d.loc)+"   ·   "+fmt.Sprintf(tr(l, "generated"), formatTime(l, now, d.loc)))
	d.y += 6
	d.cell(margin, d.y, contentW, 5, 10, false, colMuted, gopdf.Left,
		fmt.Sprintf(tr(l, "objectsMissed"), r.Summary.Missed, r.Summary.Objects))
	d.y += 8

	// summary tiles
	status, tone := tr(l, "noData"), colNeutral
	if r.SLAMet != nil {
		status, tone = tr(l, "missed"), colBad
		if *r.SLAMet {
			status, tone = tr(l, "met"), colOK
		}
	}
	tiles := []struct {
		label, value string
		tone         rgb
	}{
		{tr(l, "availability"), FormatPercent(l, r.Availability), tone},
		{tr(l, "slaTarget"), formatTarget(l, r.SLATarget), colText},
		{tr(l, "sla"), status, tone},
		{tr(l, "incidents"), strconv.Itoa(r.Summary.Incidents), colText},
		{tr(l, "downtime"), FormatDuration(l, r.Summary.DowntimeSec), colText},
		{tr(l, "maintenance"), FormatDuration(l, r.Summary.MaintenanceSec), colText},
	}
	tw := (contentW - 5*3) / 6
	for i, t := range tiles {
		x := margin + float64(i)*(tw+3)
		d.rect(x, d.y, tw, 18, colStripe)
		d.rect(x, d.y, 1.2, 18, t.tone)
		d.cell(x+3, d.y+2, tw-4, 4, 7, false, colMuted, gopdf.Left, t.label)
		d.cell(x+3, d.y+8, tw-4, 7, 11, true, t.tone, gopdf.Left, t.value)
	}
	d.y += 24

	d.dailyChart(r)

	d.objects(tr(l, "systems"), r.Systems)
	d.objects(tr(l, "devices"), r.Devices)
	d.objects(tr(l, "checks"), r.Checks)
	d.incidents(r.Incidents)
	d.maintenance(r.Maintenance)

	d.need(12)
	d.y += 2
	d.setFont(7.5, false)
	d.color(colMuted)
	d.pdf.SetXY(margin, d.y)
	d.fail(d.pdf.MultiCell(&gopdf.Rect{W: contentW, H: 10}, tr(l, "method")))
	d.y += 10
}

func (d *pdfDoc) section(title string) {
	d.need(20)
	d.cell(margin, d.y, contentW, 7, 12, true, colText, gopdf.Left, title)
	d.y += 8
}

func (d *pdfDoc) dailyChart(r Report) {
	if len(r.Days) == 0 {
		return
	}
	const h = 32.0
	d.section(tr(d.locale, "daily"))
	// the scale starts a bit below the lowest value or the target, so small differences stay visible
	low := r.SLATarget
	for _, day := range r.Days {
		if day.Availability != nil && *day.Availability < low {
			low = *day.Availability
		}
	}
	low = math.Max(0, math.Floor(low-(100-low)*0.5-0.5))
	if low > 99 {
		low = 99
	}
	axisW := 12.0
	x0, y0, w := margin+axisW, d.y, contentW-axisW
	d.pdf.SetStrokeColor(colLine.r, colLine.g, colLine.b)
	d.pdf.SetLineWidth(0.2)
	d.pdf.Line(x0, y0, x0+w, y0)
	d.pdf.Line(x0, y0+h, x0+w, y0+h)
	d.cell(margin, y0-2, axisW-1, 4, 6.5, false, colMuted, gopdf.Right, "100 %")
	d.cell(margin, y0+h-2, axisW-1, 4, 6.5, false, colMuted, gopdf.Right, strconv.FormatFloat(low, 'f', -1, 64)+" %")
	bw := w / float64(len(r.Days))
	for i, day := range r.Days {
		x := x0 + float64(i)*bw
		if day.Availability == nil {
			continue
		}
		v := (*day.Availability - low) / (100 - low)
		v = math.Max(0.02, math.Min(1, v))
		c := colOK
		if *day.Availability < r.SLATarget {
			c = colBad
		}
		d.rect(x+bw*0.15, y0+h*(1-v), bw*0.7, h*v, c)
	}
	// target line
	ty := y0 + h*(1-(r.SLATarget-low)/(100-low))
	d.pdf.SetStrokeColor(d.accent.r, d.accent.g, d.accent.b)
	d.pdf.SetLineWidth(0.4)
	d.pdf.SetLineType("dashed")
	d.pdf.Line(x0, ty, x0+w, ty)
	d.pdf.SetLineType("")
	// day labels (every few days)
	step := int(math.Ceil(float64(len(r.Days)) / 16))
	for i := 0; i < len(r.Days); i += step {
		label := r.Days[i].Date[8:10] + "." + r.Days[i].Date[5:7] + "."
		if d.locale != "de" {
			label = r.Days[i].Date[5:]
		}
		d.cell(x0+float64(i)*bw-2, y0+h+0.5, bw*float64(step)+4, 4, 6, false, colMuted, gopdf.Left, label)
	}
	d.y += h + 8
}

type column struct {
	title string
	w     float64
	align int
}

// table draws rows with a header that is repeated on every page.
func (d *pdfDoc) table(cols []column, rows [][]string, tones [][]rgb) {
	const rowH = 5.5
	head := func() {
		x := margin
		d.rect(margin, d.y, contentW, rowH, colStripe)
		for _, c := range cols {
			d.cell(x+1, d.y, c.w-2, rowH, 7.5, true, colMuted, c.align, c.title)
			x += c.w
		}
		d.y += rowH
	}
	head()
	for i, row := range rows {
		if d.need(rowH) {
			head()
		}
		x := margin
		for j, c := range cols {
			tone := colText
			if tones != nil && tones[i] != nil && tones[i][j] != (rgb{}) {
				tone = tones[i][j]
			}
			d.cell(x+1, d.y, c.w-2, rowH, 8, j == 0, tone, c.align, row[j])
			x += c.w
		}
		d.pdf.SetStrokeColor(colLine.r, colLine.g, colLine.b)
		d.pdf.SetLineWidth(0.1)
		d.pdf.Line(margin, d.y+rowH, margin+contentW, d.y+rowH)
		d.y += rowH
	}
	d.y += 6
}

func (d *pdfDoc) none() {
	d.cell(margin, d.y, contentW, 5, 8.5, false, colMuted, gopdf.Left, tr(d.locale, "none"))
	d.y += 10
}

func (d *pdfDoc) objects(title string, list []Object) {
	if len(list) == 0 {
		return
	}
	l := d.locale
	d.section(title)
	cols := []column{
		{tr(l, "name"), 46, gopdf.Left}, {tr(l, "site"), 24, gopdf.Left}, {tr(l, "availability"), 24, gopdf.Right},
		{tr(l, "downtime"), 24, gopdf.Right}, {tr(l, "maintenance"), 24, gopdf.Right}, {tr(l, "incidents"), 18, gopdf.Right},
		{tr(l, "sla"), 0, gopdf.Right},
	}
	cols[len(cols)-1].w = contentW - sumW(cols)
	var rows [][]string
	var tones [][]rgb
	for _, o := range list {
		sla, tone := "–", rgb{}
		if o.SLAMet != nil {
			sla, tone = tr(l, "missed"), colBad
			if *o.SLAMet {
				sla, tone = tr(l, "met"), colOK
			}
		}
		rows = append(rows, []string{o.Name, o.Site, FormatPercent(l, o.Availability), FormatDuration(l, o.DowntimeSec),
			FormatDuration(l, o.MaintenanceSec), strconv.Itoa(o.Incidents), sla})
		tones = append(tones, []rgb{{}, {}, tone, {}, {}, {}, tone})
	}
	d.table(cols, rows, tones)
}

func sumW(cols []column) float64 {
	var s float64
	for _, c := range cols {
		s += c.w
	}
	return s
}

func (d *pdfDoc) incidents(list []Incident) {
	l := d.locale
	d.section(tr(l, "incidents"))
	if len(list) == 0 {
		d.none()
		return
	}
	cols := []column{
		{tr(l, "start"), 28, gopdf.Left}, {tr(l, "end"), 28, gopdf.Left}, {tr(l, "kind"), 18, gopdf.Left},
		{tr(l, "object"), 50, gopdf.Left}, {tr(l, "duration"), 22, gopdf.Right}, {tr(l, "counted"), 0, gopdf.Right},
	}
	cols[len(cols)-1].w = contentW - sumW(cols)
	var rows [][]string
	var tones [][]rgb
	for _, in := range list {
		end := tr(l, "ongoing")
		if in.End != nil {
			end = formatTime(l, *in.End, d.loc)
		}
		counted := FormatDuration(l, in.DowntimeSec)
		if in.Maintenance {
			counted += " (" + tr(l, "inMaintenance") + ")"
		}
		rows = append(rows, []string{formatTime(l, in.Start, d.loc), end, tr(l, "kind."+in.Kind), in.Object,
			FormatDuration(l, in.DurationSec), counted})
		tone := rgb{}
		if in.End == nil {
			tone = colBad
		}
		tones = append(tones, []rgb{{}, tone, {}, {}, {}, {}})
	}
	d.table(cols, rows, tones)
}

func (d *pdfDoc) maintenance(list []Maintenance) {
	l := d.locale
	d.section(tr(l, "maintenance"))
	if len(list) == 0 {
		d.none()
		return
	}
	// reasons are internal notes: reports for customers come without them (Redact), and without the column
	withReason := false
	for _, m := range list {
		withReason = withReason || strings.TrimSpace(m.Reason) != ""
	}
	cols := []column{
		{tr(l, "start"), 28, gopdf.Left}, {tr(l, "end"), 28, gopdf.Left}, {tr(l, "duration"), 22, gopdf.Right},
		{tr(l, "scope"), 40, gopdf.Left}, {tr(l, "reason"), 0, gopdf.Left},
	}
	if !withReason {
		cols = cols[:4]
		cols[3].w = 0
	}
	cols[len(cols)-1].w = contentW - sumW(cols)
	var rows [][]string
	for _, m := range list {
		scope := m.Scope
		if scope == "" {
			scope = tr(l, "wholeTenant")
		}
		row := []string{formatTime(l, m.Start, d.loc), formatTime(l, m.End, d.loc), FormatDuration(l, m.DurationSec), scope}
		if withReason {
			row = append(row, strings.TrimSpace(m.Reason))
		}
		rows = append(rows, row)
	}
	d.table(cols, rows, nil)
}
