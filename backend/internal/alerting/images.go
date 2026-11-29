// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package alerting

import (
	"context"
	"slices"
	"sort"
	"strconv"
	"strings"

	"ironwatch/internal/store"
)

// KindImageVuln: a running container uses an image with a vulnerability that is actively exploited (CISA KEV) or
// critical and fixed in a newer version (agent module "imagescan", Trivy). Critical findings without a fix are left
// out: nothing can be done about them but wait, and every larger base image has some.
const KindImageVuln = "image_vuln"

// ImageHit is an image of running containers with alert-worthy vulnerabilities.
type ImageHit struct {
	Tenant, Host string
	Image        string   // first tag, or the short image ID
	Containers   []string // running containers using it
	Exploited    []string // CVEs in the KEV catalogue
	Critical     []string // other critical CVEs with a fixed version
}

// ImageSource lists images of running containers with exploited or fixable critical vulnerabilities (implemented
// by the platform).
type ImageSource interface {
	ImageVulns(ctx context.Context) ([]ImageHit, error)
}

// GroupImageFindings turns vulnerabilities of images of running containers into one hit per image: the CVEs in kev
// (exploited) and the other critical ones with a fixed version.
func GroupImageFindings(findings []store.ImageFinding, kev map[string]bool) []ImageHit {
	byImage := map[int64]int{}
	var out []ImageHit
	seen := map[string]bool{}
	for _, f := range findings {
		if !f.Image.Running {
			continue
		}
		exploited := kev[f.CVE]
		if !exploited && (f.Severity != "critical" || f.Fixed == "") {
			continue
		}
		i, ok := byImage[f.Image.ID]
		if !ok {
			// the alert's subject: the alphabetically first tag (stable whatever order Docker lists them in), else the
			// short image ID
			name := f.Image.ImageID
			if len(f.Image.Tags) > 0 {
				name = slices.Min(f.Image.Tags)
			} else if len(name) > 19 {
				name = strings.TrimPrefix(name, "sha256:")[:12]
			}
			h := ImageHit{Tenant: f.Image.Tenant, Host: f.Image.Host, Image: name}
			for _, c := range f.Image.Containers {
				if c.Running {
					h.Containers = append(h.Containers, c.Name)
				}
			}
			i = len(out)
			byImage[f.Image.ID] = i
			out = append(out, h)
		}
		key := strconv.FormatInt(f.Image.ID, 10) + "|" + f.CVE
		if seen[key] {
			continue // the same CVE in several packages
		}
		seen[key] = true
		if exploited {
			out[i].Exploited = append(out[i].Exploited, f.CVE)
		} else {
			out[i].Critical = append(out[i].Critical, f.CVE)
		}
	}
	return out
}

// maxImageCVEs limits the CVEs listed in a notification.
const maxImageCVEs = 15

func imageViolations(ctx context.Context, src Source, hosts []store.HostRecord) ([]Violation, error) {
	is, ok := src.(ImageSource)
	if !ok {
		return nil, nil
	}
	hits, err := is.ImageVulns(ctx)
	if err != nil {
		return nil, err
	}
	sites := map[string]string{}
	for _, h := range hosts {
		sites[h.Tenant+"|"+strings.ToLower(h.Host)] = h.Site
	}
	known := func(tenant, host string) bool { _, ok := sites[tenant+"|"+strings.ToLower(host)]; return ok }
	var out []Violation
	for _, h := range hits {
		n := len(h.Exploited) + len(h.Critical)
		if n == 0 || !known(h.Tenant, h.Host) {
			continue // nothing to report, or the system was removed
		}
		cves := append(append([]string{}, h.Exploited...), h.Critical...)
		lines := make([]string, 0, maxImageCVEs+2)
		for i, c := range cves {
			if i == maxImageCVEs {
				lines = append(lines, "…")
				break
			}
			if i < len(h.Exploited) {
				c += " (CISA KEV)"
			}
			lines = append(lines, c)
		}
		if len(h.Containers) > 0 {
			sort.Strings(h.Containers)
			lines = append(lines, "containers: "+strings.Join(h.Containers, ", "))
		}
		out = append(out, Violation{
			Tenant: h.Tenant, Site: sites[h.Tenant+"|"+strings.ToLower(h.Host)], Host: h.Host,
			Subject: h.Image, Value: float64(n), Details: strings.Join(lines, "\n"),
		})
	}
	return out, nil
}
