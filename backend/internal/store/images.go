// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package store

import (
	"context"
	"encoding/json"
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

// ImagesToScan returns up to limit image IDs of a system that were never scanned, changed (new image ID) or were
// last scanned before `before`: images of running containers first, then the oldest results.
func (s *Store) ImagesToScan(ctx context.Context, tenant, host string, before time.Time, limit int) ([]string, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT image_id FROM container_images
		WHERE tenant = $1 AND host = $2 AND (scanned_at IS NULL OR scanned_at < $3)
		ORDER BY scanned_at IS NOT NULL, running DESC, scanned_at NULLS FIRST, image_id
		LIMIT $4`, tenant, host, before, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// SaveImageScan replaces the results of an image (ErrNotFound if the system did not report it).
func (s *Store) SaveImageScan(ctx context.Context, tenant, host, imageID string, res ImageScanResult) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var id int64
		// a failed scan keeps the previous findings (and their OS); the error is shown with them
		err := tx.QueryRow(ctx, `
			UPDATE container_images SET scanned_at = now(), scan_error = $4,
				os = CASE WHEN $4 = '' THEN $5 ELSE os END,
				trivy_version = CASE WHEN $6 = '' THEN trivy_version ELSE $6 END
			WHERE tenant = $1 AND host = $2 AND image_id = $3 RETURNING id`,
			tenant, host, imageID, res.Error, res.OS, res.TrivyVersion).Scan(&id)
		if err != nil {
			return mapErr(err)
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

// SaveImageSBOM stores the software bill of materials of an image (CycloneDX, gzip).
func (s *Store) SaveImageSBOM(ctx context.Context, tenant, host, imageID string, gz []byte, components int) error {
	return affected(s.pool.Exec(ctx, `
		UPDATE container_images SET sbom = $4, sbom_components = $5 WHERE tenant = $1 AND host = $2 AND image_id = $3`,
		tenant, host, imageID, gz, components))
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
	Tenant, Host string   // one system (Tenant and Host) or all
	Severities   []string // lower case
	CVEs         []string // only these (nil = all; empty = none)
	Text         string   // CVE, package or image name (substring)
	RunningOnly  bool
	Limit        int
}

// ImageFindings lists vulnerabilities of images (most severe and highest score first).
func (s *Store) ImageFindings(ctx context.Context, q ImageFindingQuery) ([]ImageFinding, error) {
	if q.CVEs != nil && len(q.CVEs) == 0 {
		return []ImageFinding{}, nil
	}
	if q.Limit <= 0 {
		q.Limit = 500
	}
	rows, err := s.pool.Query(ctx, `
		SELECT v.cve, v.pkg, v.installed, v.fixed, v.severity, v.score, v.title, v.reference, v.published,
			i.id, i.tenant, i.host, i.image_id, i.tags, i.digests, i.containers, i.running, i.scanned_at
		FROM container_image_vulns v JOIN container_images i ON i.id = v.image
		WHERE ($1 = '' OR (i.tenant = $1 AND i.host = $2))
			AND (cardinality($3::text[]) = 0 OR v.severity = ANY($3))
			AND ($4::text[] IS NULL OR v.cve = ANY($4))
			AND ($5 = '' OR v.cve ILIKE '%' || $5 || '%' OR v.pkg ILIKE '%' || $5 || '%' OR array_to_string(i.tags, ' ') ILIKE '%' || $5 || '%')
			AND (NOT $6 OR i.running)
		ORDER BY CASE v.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
			v.score DESC, v.cve, i.tenant, i.host, i.image_id, v.pkg
		LIMIT $7`, q.Tenant, q.Host, nonNilStrings(q.Severities), q.CVEs, q.Text, q.RunningOnly, q.Limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (ImageFinding, error) {
		var f ImageFinding
		var cj []byte
		err := r.Scan(&f.CVE, &f.Package, &f.Installed, &f.Fixed, &f.Severity, &f.Score, &f.Title, &f.Reference, &f.Published,
			&f.Image.ID, &f.Image.Tenant, &f.Image.Host, &f.Image.ImageID, &f.Image.Tags, &f.Image.Digests, &cj, &f.Image.Running, &f.Image.ScannedAt)
		if err != nil {
			return f, err
		}
		return f, json.Unmarshal(cj, &f.Image.Containers)
	})
}

// ImageCVEs returns the distinct CVE IDs found in images (for the threat intelligence data).
func (s *Store) ImageCVEs(ctx context.Context) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT cve FROM container_image_vulns ORDER BY cve`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}
