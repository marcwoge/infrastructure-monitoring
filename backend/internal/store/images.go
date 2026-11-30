// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package store

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
)

// Container image scanning (agent module "imagescan", see migration 0037).

// Image scan states of a system.
const (
	ImageScanOK            = "ok"
	ImageScanTrivyMissing  = "trivy_missing"
	ImageScanDockerMissing = "docker_missing"
)

// ImageContainer is a container created from an image.
type ImageContainer struct {
	Name    string `json:"name"`
	Running bool   `json:"running"`
}

// ImageInventory is an image on a system as its helper reports it.
type ImageInventory struct {
	ImageID    string
	Tags       []string
	Digests    []string
	Containers []ImageContainer
}

// ImageVuln is one vulnerable package of an image.
type ImageVuln struct {
	CVE       string  `json:"id"`
	Package   string  `json:"package"`
	Installed string  `json:"installed"`
	Fixed     string  `json:"fixed,omitempty"`
	Severity  string  `json:"severity"`
	Score     float64 `json:"score"`
	Title     string  `json:"title,omitempty"`
	Reference string  `json:"reference,omitempty"`
	Published string  `json:"published,omitempty"`
}

// ImageScanResult is the outcome of one scan.
type ImageScanResult struct {
	Error        string // "" = report accepted; timeout, failed
	OS           string
	TrivyVersion string
	Vulns        []ImageVuln
}

// ImageHostStatus is the last report of a system's image scan helper.
type ImageHostStatus struct {
	Tenant       string    `json:"tenant"`
	Host         string    `json:"host"`
	Status       string    `json:"status"`
	TrivyVersion string    `json:"trivyVersion,omitempty"`
	ReportedAt   time.Time `json:"reportedAt"`
}

// ContainerImage is an image with its scan state and the number of vulnerabilities per severity.
type ContainerImage struct {
	ID             int64            `json:"id"`
	Tenant         string           `json:"tenant"`
	Host           string           `json:"host"`
	ImageID        string           `json:"imageId"`
	Tags           []string         `json:"tags"`
	Digests        []string         `json:"digests"`
	Containers     []ImageContainer `json:"containers"`
	Running        bool             `json:"running"`
	LastSeen       time.Time        `json:"lastSeen"`
	ScannedAt      *time.Time       `json:"scannedAt"`
	ScanError      string           `json:"scanError,omitempty"`
	OS             string           `json:"os,omitempty"`
	TrivyVersion   string           `json:"trivyVersion,omitempty"`
	SBOMComponents int              `json:"sbomComponents"`
	HasSBOM        bool             `json:"hasSbom"`
	Counts         map[string]int   `json:"vulns"`
	Fixable        int              `json:"fixable"` // vulnerabilities with a fixed version
}

// SetImageInventory records a helper report: the system's status and, unless Docker is missing, its images. Images
// no longer reported are removed with their results; images without tags and containers (dangling layers of earlier
// builds) are not kept.
func (s *Store) SetImageInventory(ctx context.Context, tenant, host, status, trivyVersion string, images []ImageInventory) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			INSERT INTO image_scan_hosts (tenant, host, status, trivy_version, reported_at) VALUES ($1, $2, $3, $4, now())
			ON CONFLICT (tenant, host) DO UPDATE SET status = EXCLUDED.status, trivy_version = EXCLUDED.trivy_version,
				reported_at = EXCLUDED.reported_at`, tenant, host, status, trivyVersion); err != nil {
			return err
		}
		if status == ImageScanDockerMissing {
			return nil // nothing known about the images: keep the last results
		}
		keep := []string{}
		for _, im := range images {
			if len(im.Tags) == 0 && len(im.Containers) == 0 {
				continue
			}
			running := false
			for _, c := range im.Containers {
				running = running || c.Running
			}
			containers := im.Containers
			if containers == nil {
				containers = []ImageContainer{}
			}
			cj, _ := json.Marshal(containers)
			if _, err := tx.Exec(ctx, `
				INSERT INTO container_images (tenant, host, image_id, tags, digests, containers, running)
				VALUES ($1, $2, $3, $4, $5, $6, $7)
				ON CONFLICT (tenant, host, image_id) DO UPDATE SET tags = EXCLUDED.tags, digests = EXCLUDED.digests,
					containers = EXCLUDED.containers, running = EXCLUDED.running, last_seen = now()`,
				tenant, host, im.ImageID, nonNilStrings(im.Tags), nonNilStrings(im.Digests), cj, running); err != nil {
				return err
			}
			keep = append(keep, im.ImageID)
		}
		_, err := tx.Exec(ctx, `DELETE FROM container_images WHERE tenant = $1 AND host = $2 AND NOT image_id = ANY($3)`, tenant, host, keep)
		return err
	})
}

func nonNilStrings(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

// Scan hand-out: an image asked for is not asked for again within ScanRequestTTL, and its report is accepted only
// within that time.
const ScanRequestTTL = 6 * time.Hour

// ImagesToScan returns up to limit image IDs of a system that were never scanned, changed (new image ID) or were
// last scanned before `before` – images of running containers first, then the oldest results – and records that
// they were asked for. Images asked for within ScanRequestTTL are left out (their report may still come).
func (s *Store) ImagesToScan(ctx context.Context, tenant, host string, before time.Time, limit int) ([]string, error) {
	rows, err := s.pool.Query(ctx, `
		UPDATE container_images SET scan_requested_at = now()
		WHERE id IN (
			SELECT id FROM container_images
			WHERE tenant = $1 AND host = $2 AND (scanned_at IS NULL OR scanned_at < $3)
				AND (scan_requested_at IS NULL OR scan_requested_at < now() - make_interval(secs => $5))
			ORDER BY scanned_at IS NOT NULL, running DESC, scanned_at NULLS FIRST, image_id
			LIMIT $4)
		RETURNING image_id, running, scanned_at IS NOT NULL, scanned_at`, tenant, host, before, limit, ScanRequestTTL.Seconds())
	if err != nil {
		return nil, err
	}
	type pick struct {
		id               string
		running, scanned bool
		at               *time.Time
	}
	picks, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (pick, error) {
		var p pick
		err := r.Scan(&p.id, &p.running, &p.scanned, &p.at)
		return p, err
	})
	if err != nil {
		return nil, err
	}
	// RETURNING has no order: the same order as the selection
	sort.SliceStable(picks, func(i, j int) bool {
		a, b := picks[i], picks[j]
		switch {
		case a.scanned != b.scanned:
			return !a.scanned
		case a.running != b.running:
			return a.running
		case a.at != nil && b.at != nil && !a.at.Equal(*b.at):
			return a.at.Before(*b.at)
		}
		return a.id < b.id
	})
	out := make([]string, len(picks))
	for i, p := range picks {
		out[i] = p.id
	}
	return out, nil
}

// ErrNotRequested: a report for an image that was not handed out for scanning (or too long ago).
var ErrNotRequested = errors.New("image was not asked for")

// SaveImageScan replaces the results of an image (ErrNotFound if the system did not report it).
func (s *Store) SaveImageScan(ctx context.Context, tenant, host, imageID string, res ImageScanResult) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var id int64
		var requested *time.Time
		err := tx.QueryRow(ctx, `SELECT id, scan_requested_at FROM container_images WHERE tenant = $1 AND host = $2 AND image_id = $3 FOR UPDATE`,
			tenant, host, imageID).Scan(&id, &requested)
		if err != nil {
			return mapErr(err)
		}
		if requested == nil || time.Since(*requested) > ScanRequestTTL {
			return ErrNotRequested
		}
		// a failed scan keeps the previous findings (and their OS); the error is shown with them. The hand-out is used up.
		if _, err := tx.Exec(ctx, `
			UPDATE container_images SET scanned_at = now(), scan_error = $2, scan_requested_at = NULL,
				os = CASE WHEN $2 = '' THEN $3 ELSE os END,
				trivy_version = CASE WHEN $4 = '' THEN trivy_version ELSE $4 END
			WHERE id = $1`, id, res.Error, res.OS, res.TrivyVersion); err != nil {
			return err
		}
		if res.Error != "" {
			return nil
		}
		if _, err := tx.Exec(ctx, `DELETE FROM container_image_vulns WHERE image = $1`, id); err != nil {
			return err
		}
		rows := make([][]any, 0, len(res.Vulns))
		seen := map[[3]string]bool{}
		for _, v := range res.Vulns {
			k := [3]string{v.CVE, v.Package, v.Installed}
			if seen[k] {
				continue // the same package in several layers or targets
			}
			seen[k] = true
			rows = append(rows, []any{id, v.CVE, v.Package, v.Installed, v.Fixed, v.Severity, v.Score, v.Title, v.Reference, v.Published})
		}
		_, err = tx.CopyFrom(ctx, pgx.Identifier{"container_image_vulns"},
			[]string{"image", "cve", "pkg", "installed", "fixed", "severity", "score", "title", "reference", "published"},
			pgx.CopyFromRows(rows))
		return err
	})
}

// SBOMWindow: the SBOM of an image is accepted only this long after its report.
const SBOMWindow = time.Hour

// SaveImageSBOM stores the software bill of materials of an image (CycloneDX, gzip). It is accepted only shortly
// after an accepted report of the image (ErrNotRequested otherwise).
func (s *Store) SaveImageSBOM(ctx context.Context, tenant, host, imageID string, gz []byte, components int) error {
	err := affected(s.pool.Exec(ctx, `
		UPDATE container_images SET sbom = $4, sbom_components = $5
		WHERE tenant = $1 AND host = $2 AND image_id = $3 AND scan_error = '' AND scanned_at > now() - make_interval(secs => $6)`,
		tenant, host, imageID, gz, components, SBOMWindow.Seconds()))
	if errors.Is(err, ErrNotFound) {
		var n int
		if s.pool.QueryRow(ctx, `SELECT count(*) FROM container_images WHERE tenant = $1 AND host = $2 AND image_id = $3`, tenant, host, imageID).Scan(&n) == nil && n > 0 {
			return ErrNotRequested
		}
	}
	return err
}

// DeleteImageScans removes the image scan state and findings of a system (agent deleted, module unassigned).
func (s *Store) DeleteImageScans(ctx context.Context, tenant, host string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM container_images WHERE tenant = $1 AND host = $2`, tenant, host); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM image_scan_hosts WHERE tenant = $1 AND host = $2`, tenant, host)
		return err
	})
}

// ImageSBOM returns an image and its software bill of materials (nil if none).
func (s *Store) ImageSBOM(ctx context.Context, id int64) (ContainerImage, []byte, error) {
	var im ContainerImage
	var gz []byte
	err := s.pool.QueryRow(ctx, `SELECT tenant, host, image_id, tags, sbom FROM container_images WHERE id = $1`, id).
		Scan(&im.Tenant, &im.Host, &im.ImageID, &im.Tags, &gz)
	return im, gz, mapErr(err)
}

// ImageHostStatuses returns the last report of every system with the image scan helper.
func (s *Store) ImageHostStatuses(ctx context.Context) ([]ImageHostStatus, error) {
	rows, err := s.pool.Query(ctx, `SELECT tenant, host, status, trivy_version, reported_at FROM image_scan_hosts ORDER BY tenant, host`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (ImageHostStatus, error) {
		var h ImageHostStatus
		err := r.Scan(&h.Tenant, &h.Host, &h.Status, &h.TrivyVersion, &h.ReportedAt)
		return h, err
	})
}

// ListContainerImages returns the images of all systems (host "" ) or of one system, with their vulnerability counts.
func (s *Store) ListContainerImages(ctx context.Context, tenant, host string) ([]ContainerImage, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT i.id, i.tenant, i.host, i.image_id, i.tags, i.digests, i.containers, i.running, i.last_seen, i.scanned_at,
			i.scan_error, i.os, i.trivy_version, i.sbom_components, i.sbom IS NOT NULL,
			coalesce((SELECT jsonb_object_agg(severity, n) FROM (
				SELECT severity, count(DISTINCT cve) AS n FROM container_image_vulns WHERE image = i.id GROUP BY severity) c), '{}'),
			(SELECT count(DISTINCT cve) FROM container_image_vulns WHERE image = i.id AND fixed <> '')
		FROM container_images i
		WHERE ($1 = '' OR (i.tenant = $1 AND i.host = $2))
		ORDER BY i.tenant, i.host, i.running DESC, i.tags[1] NULLS LAST, i.image_id`, tenant, host)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (ContainerImage, error) {
		var im ContainerImage
		var cj, counts []byte
		err := r.Scan(&im.ID, &im.Tenant, &im.Host, &im.ImageID, &im.Tags, &im.Digests, &cj, &im.Running, &im.LastSeen, &im.ScannedAt,
			&im.ScanError, &im.OS, &im.TrivyVersion, &im.SBOMComponents, &im.HasSBOM, &counts, &im.Fixable)
		if err != nil {
			return im, err
		}
		if err := json.Unmarshal(cj, &im.Containers); err != nil {
			return im, err
		}
		im.Counts = map[string]int{}
		err = json.Unmarshal(counts, &im.Counts)
		return im, err
	})
}

// ImageFinding is one vulnerability of one image on one system.
type ImageFinding struct {
	ImageVuln
	Image ContainerImage `json:"image"`
}

// ImageFindingQuery selects image vulnerabilities. Empty fields match everything.
type ImageFindingQuery struct {
	Tenants      []string // only these tenants (nil = all; empty = none)
	Tenant, Host string   // one system (Tenant and Host) or all
	Severities   []string // lower case
	CVEs         []string // only these (nil = all; empty = none)
	Text         string   // CVE, package or image name (substring)
	RunningOnly  bool
	// KEV lists exploited CVEs: they are ordered first. With Alerting only they and critical findings with a fixed
	// version are selected.
	KEV      []string
	Alerting bool
	// BySeverity orders by severity and score only (default: exploited, then running containers, then severity)
	BySeverity bool
	Limit      int
}

// ImageFindings lists vulnerabilities of images – exploited ones (KEV) first, then those of running containers, then
// by severity and score – and the number of all matching findings.
func (s *Store) ImageFindings(ctx context.Context, q ImageFindingQuery) ([]ImageFinding, int, error) {
	if (q.CVEs != nil && len(q.CVEs) == 0) || (q.Tenants != nil && len(q.Tenants) == 0) {
		return []ImageFinding{}, 0, nil
	}
	if q.Limit <= 0 {
		q.Limit = 500
	}
	rows, err := s.pool.Query(ctx, `
		SELECT v.cve, v.pkg, v.installed, v.fixed, v.severity, v.score, v.title, v.reference, v.published,
			i.id, i.tenant, i.host, i.image_id, i.tags, i.digests, i.containers, i.running, i.scanned_at,
			count(*) OVER ()
		FROM container_image_vulns v JOIN container_images i ON i.id = v.image
		WHERE ($1 = '' OR (i.tenant = $1 AND i.host = $2))
			AND (cardinality($3::text[]) = 0 OR v.severity = ANY($3))
			AND ($4::text[] IS NULL OR v.cve = ANY($4))
			AND ($5 = '' OR v.cve ILIKE '%' || $5 || '%' OR v.pkg ILIKE '%' || $5 || '%' OR array_to_string(i.tags, ' ') ILIKE '%' || $5 || '%')
			AND (NOT $6 OR i.running)
			AND ($8::text[] IS NULL OR i.tenant = ANY($8))
			AND (NOT $9 OR (v.severity = 'critical' AND v.fixed <> '') OR v.cve = ANY($10::text[]))
		ORDER BY v.cve = ANY($10::text[]) DESC, (NOT $11 AND i.running) DESC,
			CASE v.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
			v.score DESC, v.cve, i.tenant, i.host, i.image_id, v.pkg
		LIMIT $7`, q.Tenant, q.Host, nonNilStrings(q.Severities), q.CVEs, q.Text, q.RunningOnly, q.Limit, q.Tenants,
		q.Alerting, nonNilStrings(q.KEV), q.BySeverity)
	if err != nil {
		return nil, 0, err
	}
	total := 0
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (ImageFinding, error) {
		var f ImageFinding
		var cj []byte
		err := r.Scan(&f.CVE, &f.Package, &f.Installed, &f.Fixed, &f.Severity, &f.Score, &f.Title, &f.Reference, &f.Published,
			&f.Image.ID, &f.Image.Tenant, &f.Image.Host, &f.Image.ImageID, &f.Image.Tags, &f.Image.Digests, &cj, &f.Image.Running, &f.Image.ScannedAt,
			&total)
		if err != nil {
			return f, err
		}
		return f, json.Unmarshal(cj, &f.Image.Containers)
	})
	return out, total, err
}

// ImageCVEs returns the distinct CVE IDs found in images (for the threat intelligence data).
func (s *Store) ImageCVEs(ctx context.Context) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT cve FROM container_image_vulns ORDER BY cve`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// ImageScanSystems returns the systems that reported to the image scan helper endpoints.
func (s *Store) ImageScanSystems(ctx context.Context) ([][2]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT tenant, host FROM image_scan_hosts ORDER BY tenant, host`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) ([2]string, error) {
		var t [2]string
		err := r.Scan(&t[0], &t[1])
		return t, err
	})
}

// ImageSystemCVE is one CVE found in an image used by a running container on one system.
type ImageSystemCVE struct {
	Tenant, Host, CVE string
}

// RunningImageCVEs lists, without limit, each distinct (system, CVE) pair of images used by running containers whose
// severity is one of severities or whose CVE is one of cves.
func (s *Store) RunningImageCVEs(ctx context.Context, severities, cves []string) ([]ImageSystemCVE, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT i.tenant, i.host, v.cve
		FROM container_image_vulns v JOIN container_images i ON i.id = v.image
		WHERE i.running AND (v.severity = ANY($1::text[]) OR v.cve = ANY($2::text[]))
		ORDER BY i.tenant, i.host, v.cve`, nonNilStrings(severities), nonNilStrings(cves))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (ImageSystemCVE, error) {
		var c ImageSystemCVE
		err := r.Scan(&c.Tenant, &c.Host, &c.CVE)
		return c, err
	})
}
