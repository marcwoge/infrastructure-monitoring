// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package alerting

import (
	"context"
	"strconv"
	"strings"

	"ironwatch/internal/store"
)

// KindFirmwareVuln: a device runs firmware with a vulnerability that is actively exploited (CISA KEV) or critical and
// fixed in a newer version (inventory of extension packages matched against the NVD). As for container images,
// critical findings without a known fix are left out: nothing can be done about them but wait.
const KindFirmwareVuln = "firmware_vuln"

// FirmwareHit is a device component with alert-worthy firmware vulnerabilities.
type FirmwareHit struct {
	Tenant, Host string
	Subject      string   // the component, or vendor and product with version
	Exploited    []string // CVEs in the KEV catalogue
	Critical     []string // other critical CVEs with a fixed version
	Fixed        string   // the highest fixed version named for them
}

// FirmwareSource lists devices with exploited or fixable critical firmware vulnerabilities (implemented by the
// platform).
type FirmwareSource interface {
	FirmwareVulns(ctx context.Context) ([]FirmwareHit, error)
}

// firmwareSubject names an inventory item in an alert: its component, else what runs on the device.
func firmwareSubject(it store.InventoryRecord) string {
	if it.Component != "" {
		return it.Component
	}
	name := strings.TrimSpace(it.Vendor + " " + it.Product)
	if name == "" {
		name = it.Kind
	}
	return name
}

// GroupFirmwareFindings turns firmware vulnerabilities into one hit per inventory item: the CVEs in kev (exploited)
// and the other critical ones with a fixed version.
func GroupFirmwareFindings(findings []store.FirmwareFinding, kev map[string]bool) []FirmwareHit {
	byItem := map[int64]int{}
	var out []FirmwareHit
	for _, f := range findings {
		exploited := kev[f.CVE]
		if !exploited && (f.Severity != "critical" || f.Fixed == "") {
			continue
		}
		i, ok := byItem[f.Item.ID]
		if !ok {
			i = len(out)
			byItem[f.Item.ID] = i
			out = append(out, FirmwareHit{Tenant: f.Item.Tenant, Host: f.Item.Host, Subject: firmwareSubject(f.Item)})
		}
		if exploited {
			out[i].Exploited = append(out[i].Exploited, f.CVE)
		} else {
			out[i].Critical = append(out[i].Critical, f.CVE)
		}
		if f.Fixed != "" && (out[i].Fixed == "" || newerVersion(f.Fixed, out[i].Fixed)) {
			out[i].Fixed = f.Fixed
		}
	}
	return out
}

// newerVersion compares dotted versions numerically where possible (only for the hint in the notification).
func newerVersion(a, b string) bool {
	pa, pb := strings.FieldsFunc(a, notDigit), strings.FieldsFunc(b, notDigit)
	for i := 0; i < len(pa) && i < len(pb); i++ {
		x, err1 := strconv.Atoi(pa[i])
		y, err2 := strconv.Atoi(pb[i])
		if err1 != nil || err2 != nil {
			return a > b
		}
		if x != y {
			return x > y
		}
	}
	return len(pa) > len(pb)
}

func notDigit(r rune) bool { return r < '0' || r > '9' }

// maxFirmwareCVEs limits the CVEs listed in a notification.
const maxFirmwareCVEs = 15

func firmwareViolations(ctx context.Context, src Source, hosts []store.HostRecord) ([]Violation, error) {
	fs, ok := src.(FirmwareSource)
	if !ok {
		return nil, nil
	}
	hits, err := fs.FirmwareVulns(ctx)
	if err != nil {
		return nil, err
	}
	sites := map[string]string{}
	for _, h := range hosts {
		sites[h.Tenant+"|"+strings.ToLower(h.Host)] = h.Site
	}
	var out []Violation
	for _, h := range hits {
		site, known := sites[h.Tenant+"|"+strings.ToLower(h.Host)]
		n := len(h.Exploited) + len(h.Critical)
		if n == 0 || !known {
			continue // nothing to report, or the system was removed
		}
		cves := append(append([]string{}, h.Exploited...), h.Critical...)
		lines := make([]string, 0, maxFirmwareCVEs+2)
		for i, c := range cves {
			if i == maxFirmwareCVEs {
				lines = append(lines, "…")
				break
			}
			if i < len(h.Exploited) {
				c += " (CISA KEV)"
			}
			lines = append(lines, c)
		}
		if h.Fixed != "" {
			lines = append(lines, "fixed in: "+h.Fixed)
		}
		out = append(out, Violation{Tenant: h.Tenant, Site: site, Host: h.Host, Subject: h.Subject, Value: float64(n),
			Details: strings.Join(lines, "\n")})
	}
	return out, nil
}
