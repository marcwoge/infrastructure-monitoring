// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

// Package imagescan reads what the image scan helper of a Linux agent (agent module "imagescan") sends: the list of
// local Docker images with the containers using them, the vulnerability reports of Trivy (trivy image --format json)
// and the software bills of materials derived from them (trivy convert --format cyclonedx).
//
// The helper is a shell script and sends the image list as plain text, one record per line, so that it needs no
// JSON tooling on the system:
//
//	status ok|trivy_missing|docker_missing
//	trivy 0.58.1
//	image sha256:<64 hex> <tags, comma-separated, or -> <repo digests, comma-separated, or ->
//	container <name> sha256:<64 hex> true|false
//
// Unknown or malformed lines are skipped.
package imagescan

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sort"
	"strings"

	"ironwatch/internal/store"
)

// Inventory is a parsed image list.
type Inventory struct {
	Status       string
	TrivyVersion string
	Images       []store.ImageInventory
}

var (
	imageIDRe   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	imageRefRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:@+-]{0,254}$`)
	container   = regexp.MustCompile(`^/?([A-Za-z0-9][A-Za-z0-9_.-]{0,127})$`)
	versionRe   = regexp.MustCompile(`^v?[0-9][0-9A-Za-z.+_-]{0,39}$`)
	maxImages   = 2000
	statusNames = []string{store.ImageScanOK, store.ImageScanTrivyMissing, store.ImageScanDockerMissing}
)

// ValidImageID reports whether id is an image ID (sha256:…).
func ValidImageID(id string) bool { return imageIDRe.MatchString(id) }

// ParseInventory reads an image list.
func ParseInventory(r io.Reader) (Inventory, error) {
	inv := Inventory{}
	byID := map[string]int{}
	var containers [][3]string
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 0 {
			continue
		}
		switch f[0] {
		case "status":
			if len(f) == 2 && slices.Contains(statusNames, f[1]) {
				inv.Status = f[1]
			}
		case "trivy":
			if len(f) == 2 && versionRe.MatchString(f[1]) {
				inv.TrivyVersion = strings.TrimPrefix(f[1], "v")
			}
		case "image":
			if len(f) != 4 || !imageIDRe.MatchString(f[1]) || len(inv.Images) >= maxImages {
				continue
			}
			if _, dup := byID[f[1]]; dup {
				continue
			}
			byID[f[1]] = len(inv.Images)
			inv.Images = append(inv.Images, store.ImageInventory{ImageID: f[1], Tags: refs(f[2], false), Digests: refs(f[3], true)})
		case "container":
			if len(f) == 4 {
				containers = append(containers, [3]string{f[1], f[2], f[3]})
			}
		}
	}
	if err := sc.Err(); err != nil {
		return inv, err
	}
	if inv.Status == "" {
		return inv, errors.New("no status line")
	}
	for _, c := range containers {
		m := container.FindStringSubmatch(c[0])
		i, ok := byID[c[1]]
		if m == nil || !ok || (c[2] != "true" && c[2] != "false") {
			continue
		}
		inv.Images[i].Containers = append(inv.Images[i].Containers, store.ImageContainer{Name: m[1], Running: c[2] == "true"})
	}
	for i := range inv.Images {
		sort.Slice(inv.Images[i].Containers, func(a, b int) bool { return inv.Images[i].Containers[a].Name < inv.Images[i].Containers[b].Name })
	}
	return inv, nil
}

// refs splits a comma-separated list of image references ("-" = none). "<none>:<none>" and the like are dropped.
func refs(s string, digests bool) []string {
	out := []string{}
	if s == "-" {
		return out
	}
	for _, r := range strings.Split(s, ",") {
		if !imageRefRe.MatchString(r) || strings.Contains(r, "<none>") {
			continue
		}
		if digests != strings.Contains(r, "@sha256:") {
			continue
		}
		if !slices.Contains(out, r) {
			out = append(out, r)
		}
		if len(out) == 20 {
			break
		}
	}
	return out
}

// ---------- Trivy report ----------

// Report is what Ironwatch keeps of a Trivy report.
type Report struct {
	ImageID string // Metadata.ImageID ("" if Trivy did not name it)
	OS      string // e.g. "debian 12.5"
	Vulns   []store.ImageVuln
}

type trivyReport struct {
	SchemaVersion int    `json:"SchemaVersion"`
	ArtifactType  string `json:"ArtifactType"`
	Metadata      struct {
		ImageID string `json:"ImageID"`
		OS      *struct {
			Family string `json:"Family"`
			Name   string `json:"Name"`
		} `json:"OS"`
	} `json:"Metadata"`
	Results []struct {
		Target          string `json:"Target"`
		Vulnerabilities []struct {
			VulnerabilityID  string `json:"VulnerabilityID"`
			PkgName          string `json:"PkgName"`
			PkgPath          string `json:"PkgPath"`
			InstalledVersion string `json:"InstalledVersion"`
			FixedVersion     string `json:"FixedVersion"`
			Severity         string `json:"Severity"`
			Title            string `json:"Title"`
			PrimaryURL       string `json:"PrimaryURL"`
			PublishedDate    string `json:"PublishedDate"`
			CVSS             map[string]struct {
				V3Score  float64 `json:"V3Score"`
				V40Score float64 `json:"V40Score"`
				V2Score  float64 `json:"V2Score"`
			} `json:"CVSS"`
		} `json:"Vulnerabilities"`
	} `json:"Results"`
}

var vulnIDRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]{1,15}-[0-9A-Za-z][0-9A-Za-z:._-]{0,60}$`)

// ParseReport reads a Trivy JSON report (schema version 2, trivy 0.20 and newer).
func ParseReport(data []byte) (Report, error) {
	var tr trivyReport
	if err := json.Unmarshal(data, &tr); err != nil {
		return Report{}, fmt.Errorf("no Trivy JSON report: %w", err)
	}
	if tr.SchemaVersion != 2 {
		return Report{}, fmt.Errorf("unsupported Trivy report schema version %d", tr.SchemaVersion)
	}
	if tr.ArtifactType != "" && tr.ArtifactType != "container_image" {
		return Report{}, fmt.Errorf("report of a %s, not a container image", tr.ArtifactType)
	}
	rep := Report{ImageID: tr.Metadata.ImageID, Vulns: []store.ImageVuln{}}
	if os := tr.Metadata.OS; os != nil {
		rep.OS = clip(strings.TrimSpace(os.Family+" "+os.Name), 60)
	}
	for _, res := range tr.Results {
		for _, v := range res.Vulnerabilities {
			if !vulnIDRe.MatchString(v.VulnerabilityID) || v.PkgName == "" {
				continue
			}
			score := 0.0
			if c, ok := v.CVSS["nvd"]; ok {
				score = first(c.V3Score, c.V40Score, c.V2Score)
			}
			if score == 0 { // vendor scores (Red Hat, GHSA …) when the NVD has none
				for _, c := range v.CVSS {
					score = max(score, first(c.V3Score, c.V40Score, c.V2Score))
				}
			}
			pkg := v.PkgName
			if v.PkgPath != "" { // language packages: where the package sits in the image (e.g. a JAR or a Go binary)
				pkg += " (" + v.PkgPath + ")"
			}
			id := v.VulnerabilityID
			if strings.HasPrefix(strings.ToUpper(id), "CVE-") {
				id = strings.ToUpper(id) // as the threat intelligence data has them
			}
			rep.Vulns = append(rep.Vulns, store.ImageVuln{
				CVE:       id,
				Package:   clip(pkg, 300),
				Installed: clip(v.InstalledVersion, 100),
				Fixed:     clip(v.FixedVersion, 200),
				Severity:  Severity(v.Severity),
				Score:     score,
				Title:     clip(v.Title, 300),
				Reference: httpURL(v.PrimaryURL),
				Published: date(v.PublishedDate),
			})
		}
	}
	return rep, nil
}

func first(v ...float64) float64 {
	for _, x := range v {
		if x > 0 {
			return x
		}
	}
	return 0
}

// Severity maps Trivy's severities to those of the security module (UNKNOWN = pending evaluation).
func Severity(s string) string {
	switch l := strings.ToLower(s); l {
	case "critical", "high", "medium", "low":
		return l
	}
	return "pending"
}

func clip(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	// cut on a rune boundary
	for n > 0 && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}

func httpURL(s string) string {
	if (strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "http://")) && len(s) <= 500 && !strings.ContainsAny(s, " \"<>") {
		return s
	}
	return ""
}

func date(s string) string {
	if len(s) >= 10 && s[4] == '-' && s[7] == '-' {
		return s[:10]
	}
	return ""
}

// ---------- SBOM ----------

// ParseSBOM checks a CycloneDX JSON document and returns its number of components.
func ParseSBOM(data []byte) (int, error) {
	var doc struct {
		BOMFormat  string            `json:"bomFormat"`
		Components []json.RawMessage `json:"components"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return 0, fmt.Errorf("no CycloneDX JSON: %w", err)
	}
	if doc.BOMFormat != "CycloneDX" {
		return 0, errors.New("no CycloneDX JSON (bomFormat)")
	}
	return len(doc.Components), nil
}
