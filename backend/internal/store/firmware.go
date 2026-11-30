// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// Device firmware inventory and vulnerabilities (extension packages, see migration 0042).

// Assessment states of an inventory item.
const (
	FirmwarePending        = "pending"         // not assessed yet
	FirmwareAssessed       = "assessed"        // compared with the NVD data of its product
	FirmwareNoCPE          = "no_cpe"          // no NVD product known for vendor/product/model
	FirmwareUnknownProduct = "unknown_product" // the NVD has no CVE at all for the mapped product (name unknown to it)
	FirmwareUnparsed       = "unparsed"        // the version cannot be compared
	FirmwareUnavailable    = "unavailable"     // the NVD data of the product could not be loaded yet
	FirmwareDisabled       = "disabled"        // matching is switched off
)

// InventoryItem is what a package reports for one component of an instance.
type InventoryItem struct {
	Kind      string `json:"kind"`
	Component string `json:"component"`
	Vendor    string `json:"vendor"`
	Product   string `json:"product"`
	Model     string `json:"model"`
	Version   string `json:"version"`
	Serial    string `json:"serial"`
	Hardware  string `json:"hardware"`
	CPE       string `json:"cpe"`
}

// InventoryRecord is a stored inventory item with its last assessment.
type InventoryRecord struct {
	ID        int64  `json:"id"`
	Tenant    string `json:"tenant"`
	Host      string `json:"host"`
	Extension string `json:"extension"`
	InventoryItem
	FirstSeen    time.Time      `json:"firstSeen"`
	LastSeen     time.Time      `json:"lastSeen"`
	VersionSince time.Time      `json:"versionSince"`
	Current      bool           `json:"current"` // reported by the last poll
	Status       string         `json:"status"`
	MatchedCPE   string         `json:"matchedCpe,omitempty"`
	MatchVersion string         `json:"matchVersion,omitempty"`
	Incomplete   bool           `json:"incomplete"`
	Stale        bool           `json:"stale"`
	AssessedAt   *time.Time     `json:"assessedAt"`
	Counts       map[string]int `json:"vulns"`    // per severity, without the possible ones
	Possible     int            `json:"possible"` // possibly affected (condition not checkable)
	Fixable      int            `json:"fixable"`
	CVEs         []string       `json:"-"`
}

// FirmwareVuln is one vulnerability of an inventory item.
type FirmwareVuln struct {
	CVE       string  `json:"id"`
	Severity  string  `json:"severity"`
	Score     float64 `json:"score"`
	Fixed     string  `json:"fixed,omitempty"`
	Title     string  `json:"title,omitempty"`
	Published string  `json:"published,omitempty"`
	Source    string  `json:"source"`
	Possible  bool    `json:"possible,omitempty"`
}

// FirmwareAssessment is the outcome of the matcher for one inventory item.
type FirmwareAssessment struct {
	Status, MatchedCPE, MatchVersion string
	Incomplete, Stale                bool
	Vulns                            []FirmwareVuln
}

// FirmwareChange is one recorded firmware change.
type FirmwareChange struct {
	Component string    `json:"component"`
	Previous  string    `json:"previous"`
	Version   string    `json:"version"`
	ChangedAt time.Time `json:"changedAt"`
}

// SyncInventory stores the inventory of one instance. Changed versions are recorded in the history; an item whose
// vendor, product, model, version or CPE changed is assessed again (changed = true). The components in gone (missing
// from several polls in a row) no longer count as current; other items the poll did not report are left as they are
// (an optional request may have failed); PurgeInventory removes items once they are old. It returns the components
// of the instance that are current afterwards.
func (s *Store) SyncInventory(ctx context.Context, tenant, host, extension string, items []InventoryItem, gone []string,
	now time.Time) (changed bool, current []string, err error) {
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT component, vendor, product, model, version, cpe FROM device_inventory WHERE tenant = $1 AND host = $2`, tenant, host)
		if err != nil {
			return err
		}
		old := map[string]InventoryItem{}
		_, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (struct{}, error) {
			var it InventoryItem
			err := r.Scan(&it.Component, &it.Vendor, &it.Product, &it.Model, &it.Version, &it.CPE)
			old[it.Component] = it
			return struct{}{}, err
		})
		if err != nil {
			return err
		}
		b := &pgx.Batch{}
		for _, it := range items {
			prev, known := old[it.Component]
			differs := !known || prev.Vendor != it.Vendor || prev.Product != it.Product || prev.Model != it.Model ||
				prev.Version != it.Version || prev.CPE != it.CPE
			changed = changed || differs
			if known && prev.Version != it.Version {
				b.Queue(`INSERT INTO device_firmware_history (tenant, host, component, previous, version, changed_at) VALUES ($1, $2, $3, $4, $5, $6)`,
					tenant, host, it.Component, prev.Version, it.Version, now)
			}
			b.Queue(`
				INSERT INTO device_inventory (tenant, host, component, extension, kind, vendor, product, model, version, serial, hardware, cpe,
					first_seen, last_seen, version_since)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $13, $13)
				ON CONFLICT (tenant, host, component) DO UPDATE SET extension = EXCLUDED.extension, kind = EXCLUDED.kind,
					vendor = EXCLUDED.vendor, product = EXCLUDED.product, model = EXCLUDED.model, version = EXCLUDED.version,
					serial = EXCLUDED.serial, hardware = EXCLUDED.hardware, cpe = EXCLUDED.cpe, last_seen = EXCLUDED.last_seen,
					version_since = CASE WHEN device_inventory.version <> EXCLUDED.version THEN EXCLUDED.last_seen ELSE device_inventory.version_since END,
					status = CASE WHEN $14 THEN 'pending' ELSE device_inventory.status END`,
				tenant, host, it.Component, extension, it.Kind, it.Vendor, it.Product, it.Model, it.Version, it.Serial, it.Hardware, it.CPE, now, differs)
		}
		if err := tx.SendBatch(ctx, b).Close(); err != nil {
			return err
		}
		// reported components are current again; those gone for several polls no longer alert (renamed, removed)
		components := make([]string, 0, len(items))
		for _, it := range items {
			components = append(components, it.Component)
		}
		if _, err := tx.Exec(ctx, `UPDATE device_inventory SET current = (component = ANY($3))
			WHERE tenant = $1 AND host = $2 AND extension = $4 AND (component = ANY($3) OR component = ANY($5))`,
			tenant, host, components, extension, nonNilStrings(gone)); err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `SELECT component FROM device_inventory WHERE tenant = $1 AND host = $2 AND extension = $3 AND current
			ORDER BY component`, tenant, host, extension)
		if err != nil {
			return err
		}
		current, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	return changed, current, err
}

// PurgeInventory removes items not reported since before and the inventory of systems that are no longer instances
// of the package that reported them (instance deleted or renamed, package removed), with their history. Items of
// disabled instances or packages are kept with their history but no longer count as current (no alerts, no score);
// their next poll after enabling makes them current again.
func (s *Store) PurgeInventory(ctx context.Context, before time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, `
		DELETE FROM device_inventory d WHERE d.last_seen < $1 OR NOT EXISTS (
			SELECT 1 FROM extension_instances i JOIN tenants t ON t.id = i.tenant_id
			WHERE t.slug = d.tenant AND i.name = d.host AND i.extension_id = d.extension)`, before)
	if err != nil {
		return 0, err
	}
	if _, err := s.pool.Exec(ctx, `
		UPDATE device_inventory d SET current = false WHERE d.current AND NOT EXISTS (
			SELECT 1 FROM extension_instances i JOIN tenants t ON t.id = i.tenant_id JOIN extensions e ON e.id = i.extension_id
			WHERE t.slug = d.tenant AND i.name = d.host AND i.extension_id = d.extension AND i.enabled AND e.enabled)`); err != nil {
		return 0, err
	}
	_, err = s.pool.Exec(ctx, `
		DELETE FROM device_firmware_history h WHERE NOT EXISTS (
			SELECT 1 FROM device_inventory d WHERE d.tenant = h.tenant AND d.host = h.host AND d.component = h.component)`)
	return tag.RowsAffected(), err
}

// InventoryQuery selects inventory items (zero value: all).
type InventoryQuery struct {
	Tenants      []string // nil = all tenants, empty = none
	Tenant, Host string   // one system
}

// ListInventory returns inventory items with the number of vulnerabilities per severity, ordered by system.
func (s *Store) ListInventory(ctx context.Context, q InventoryQuery) ([]InventoryRecord, error) {
	if q.Tenants != nil && len(q.Tenants) == 0 {
		return []InventoryRecord{}, nil
	}
	rows, err := s.pool.Query(ctx, `
		SELECT d.id, d.tenant, d.host, d.extension, d.kind, d.component, d.vendor, d.product, d.model, d.version, d.serial, d.hardware,
			d.cpe, d.first_seen, d.last_seen, d.version_since, d.current, d.status, d.matched_cpe, d.match_version, d.incomplete,
			d.stale, d.assessed_at,
			count(*) FILTER (WHERE v.severity = 'critical' AND NOT v.possible), count(*) FILTER (WHERE v.severity = 'high' AND NOT v.possible),
			count(*) FILTER (WHERE v.severity = 'medium' AND NOT v.possible), count(*) FILTER (WHERE v.severity = 'low' AND NOT v.possible),
			count(*) FILTER (WHERE v.severity NOT IN ('critical', 'high', 'medium', 'low') AND NOT v.possible),
			count(*) FILTER (WHERE v.possible), count(*) FILTER (WHERE v.fixed <> '' AND NOT v.possible),
			coalesce(array_agg(v.cve ORDER BY v.cve) FILTER (WHERE v.cve IS NOT NULL AND NOT v.possible), '{}')
		FROM device_inventory d LEFT JOIN device_firmware_vulns v ON v.item = d.id
		WHERE ($1 = '' OR d.tenant = $1) AND ($2 = '' OR lower(d.host) = lower($2))
			AND ($3::text[] IS NULL OR d.tenant = ANY($3))
		GROUP BY d.id
		ORDER BY d.tenant, d.host, d.component`, q.Tenant, q.Host, q.Tenants)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (InventoryRecord, error) {
		var d InventoryRecord
		var c, h, m, l, p int
		err := r.Scan(&d.ID, &d.Tenant, &d.Host, &d.Extension, &d.Kind, &d.Component, &d.Vendor, &d.Product, &d.Model, &d.Version,
			&d.Serial, &d.Hardware, &d.CPE, &d.FirstSeen, &d.LastSeen, &d.VersionSince, &d.Current, &d.Status, &d.MatchedCPE,
			&d.MatchVersion, &d.Incomplete, &d.Stale, &d.AssessedAt, &c, &h, &m, &l, &p, &d.Possible, &d.Fixable, &d.CVEs)
		d.Counts = map[string]int{"critical": c, "high": h, "medium": m, "low": l, "pending": p}
		return d, err
	})
}

// SaveFirmwareAssessment replaces the assessment of an inventory item. It is skipped (false) when the item changed
// since it was read (version then differs): the next run assesses it again.
func (s *Store) SaveFirmwareAssessment(ctx context.Context, id int64, version string, a FirmwareAssessment, at time.Time) (bool, error) {
	saved := false
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE device_inventory SET status = $3, matched_cpe = $4, match_version = $5, incomplete = $6, stale = $7, assessed_at = $8
			WHERE id = $1 AND version = $2`, id, version, a.Status, a.MatchedCPE, a.MatchVersion, a.Incomplete, a.Stale, at)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		saved = true
		if _, err := tx.Exec(ctx, `DELETE FROM device_firmware_vulns WHERE item = $1`, id); err != nil {
			return err
		}
		b := &pgx.Batch{}
		for _, v := range a.Vulns {
			b.Queue(`INSERT INTO device_firmware_vulns (item, cve, severity, score, fixed, title, published, source, possible)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT (item, cve) DO NOTHING`,
				id, v.CVE, v.Severity, v.Score, v.Fixed, v.Title, v.Published, v.Source, v.Possible)
		}
		return tx.SendBatch(ctx, b).Close()
	})
	return saved, err
}

// FirmwareFindingQuery selects firmware vulnerabilities.
type FirmwareFindingQuery struct {
	Tenants      []string // nil = all tenants, empty = none
	Tenant, Host string   // one system
	Severities   []string
	CVEs         []string // nil = all, empty = none
	Text         string   // CVE, vendor, product, model or system contains
	Vendor       string   // the vendor as reported, or of the matched NVD product
	// Alerting: only what can alert – certain (not possible) findings of components the last poll reported, critical
	// with a fixed version or one of KEV
	Alerting   bool
	KEV        []string // exploited CVEs: ordered first
	BySeverity bool     // order by severity only
	Limit      int
}

// FirmwareFinding is one vulnerability of an inventory item.
type FirmwareFinding struct {
	FirmwareVuln
	Item InventoryRecord `json:"item"`
}

// FirmwareFindings lists vulnerabilities of inventory items: exploited first (KEV), then severity and score; total is
// the number of matches without the limit.
func (s *Store) FirmwareFindings(ctx context.Context, q FirmwareFindingQuery) ([]FirmwareFinding, int, error) {
	if (q.CVEs != nil && len(q.CVEs) == 0) || (q.Tenants != nil && len(q.Tenants) == 0) {
		return []FirmwareFinding{}, 0, nil
	}
	if q.Limit <= 0 {
		q.Limit = 500
	}
	rows, err := s.pool.Query(ctx, `
		SELECT v.cve, v.severity, v.score, v.fixed, v.title, v.published, v.source, v.possible,
			d.id, d.tenant, d.host, d.extension, d.kind, d.component, d.vendor, d.product, d.model, d.version, d.matched_cpe,
			d.match_version, d.version_since, d.current, d.stale, d.assessed_at, count(*) OVER ()
		FROM device_firmware_vulns v JOIN device_inventory d ON d.id = v.item
		WHERE ($1 = '' OR d.tenant = $1) AND ($2 = '' OR lower(d.host) = lower($2))
			AND (cardinality($3::text[]) = 0 OR v.severity = ANY($3))
			AND ($4::text[] IS NULL OR v.cve = ANY($4))
			AND ($5 = '' OR v.cve ILIKE '%' || $5 || '%' OR d.vendor ILIKE '%' || $5 || '%' OR d.product ILIKE '%' || $5 || '%'
				OR d.model ILIKE '%' || $5 || '%' OR d.host ILIKE '%' || $5 || '%' OR d.component ILIKE '%' || $5 || '%')
			AND ($7::text[] IS NULL OR d.tenant = ANY($7))
			AND (NOT $8 OR (d.current AND NOT v.possible AND ((v.severity = 'critical' AND v.fixed <> '') OR v.cve = ANY($9::text[]))))
			AND ($11 = '' OR d.vendor = $11 OR (d.vendor = '' AND split_part(d.matched_cpe, ':', 4) = $11))
		ORDER BY (NOT $10 AND v.cve = ANY($9::text[])) DESC, v.possible,
			CASE v.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
			v.score DESC, v.cve, d.tenant, d.host, d.component
		LIMIT $6`, q.Tenant, q.Host, nonNilStrings(q.Severities), q.CVEs, q.Text, q.Limit, q.Tenants,
		q.Alerting, nonNilStrings(q.KEV), q.BySeverity, q.Vendor)
	if err != nil {
		return nil, 0, err
	}
	total := 0
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (FirmwareFinding, error) {
		var f FirmwareFinding
		err := r.Scan(&f.CVE, &f.Severity, &f.Score, &f.Fixed, &f.Title, &f.Published, &f.Source, &f.Possible,
			&f.Item.ID, &f.Item.Tenant, &f.Item.Host, &f.Item.Extension, &f.Item.Kind, &f.Item.Component, &f.Item.Vendor,
			&f.Item.Product, &f.Item.Model, &f.Item.Version, &f.Item.MatchedCPE, &f.Item.MatchVersion, &f.Item.VersionSince,
			&f.Item.Current, &f.Item.Stale, &f.Item.AssessedAt, &total)
		return f, err
	})
	return out, total, err
}

// FirmwareCVEs returns the distinct CVEs found in device firmware.
func (s *Store) FirmwareCVEs(ctx context.Context) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT cve FROM device_firmware_vulns ORDER BY cve`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// FirmwareSystemCVE is one CVE found in the firmware of one system.
type FirmwareSystemCVE struct {
	Tenant, Host, CVE string
}

// FirmwareSystemCVEs lists, without limit, each distinct (system, CVE) pair of certain findings of currently reported
// components whose severity is one of severities or whose CVE is one of cves.
func (s *Store) FirmwareSystemCVEs(ctx context.Context, severities, cves []string) ([]FirmwareSystemCVE, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT d.tenant, d.host, v.cve
		FROM device_firmware_vulns v JOIN device_inventory d ON d.id = v.item
		WHERE d.current AND NOT v.possible AND (v.severity = ANY($1::text[]) OR v.cve = ANY($2::text[]))
		ORDER BY d.tenant, d.host, v.cve`, nonNilStrings(severities), nonNilStrings(cves))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (FirmwareSystemCVE, error) {
		var c FirmwareSystemCVE
		err := r.Scan(&c.Tenant, &c.Host, &c.CVE)
		return c, err
	})
}

// FirmwareAssessedSystems returns the systems with at least one assessed, currently reported inventory item.
func (s *Store) FirmwareAssessedSystems(ctx context.Context) ([][2]string, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT tenant, host FROM device_inventory WHERE current AND status = 'assessed' ORDER BY tenant, host`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) ([2]string, error) {
		var t [2]string
		err := r.Scan(&t[0], &t[1])
		return t, err
	})
}

// FirmwareHistory returns the recorded firmware changes of a system, newest first.
func (s *Store) FirmwareHistory(ctx context.Context, tenant, host string, limit int) ([]FirmwareChange, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT component, previous, version, changed_at FROM device_firmware_history
		WHERE tenant = $1 AND lower(host) = lower($2) ORDER BY changed_at DESC, id DESC LIMIT $3`, tenant, host, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (FirmwareChange, error) {
		var c FirmwareChange
		err := r.Scan(&c.Component, &c.Previous, &c.Version, &c.ChangedAt)
		return c, err
	})
}

// ---------- NVD product cache ----------

// NVDProduct is the cached NVD answer for one product.
type NVDProduct struct {
	CPE       string     `json:"cpe"`
	FetchedAt *time.Time `json:"fetchedAt"`
	Data      []byte     `json:"-"` // gzip-compressed JSON
	Error     string     `json:"error,omitempty"`
	ErrorAt   *time.Time `json:"errorAt,omitempty"`
	Seen      bool       `json:"seen"` // the NVD returned CVEs for it at least once
}

// WantNVDProducts marks the products the inventory needs now (new ones are added without data).
func (s *Store) WantNVDProducts(ctx context.Context, cpes []string, now time.Time) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO nvd_products (cpe, wanted_at) SELECT unnest($1::text[]), $2
		ON CONFLICT (cpe) DO UPDATE SET wanted_at = EXCLUDED.wanted_at`, nonNilStrings(cpes), now)
	return err
}

// NVDProducts returns the cached products (with data when withData).
func (s *Store) NVDProducts(ctx context.Context, withData bool) ([]NVDProduct, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT cpe, fetched_at, CASE WHEN $1 THEN data END, error, error_at, seen FROM nvd_products ORDER BY cpe`, withData)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (NVDProduct, error) {
		var p NVDProduct
		err := r.Scan(&p.CPE, &p.FetchedAt, &p.Data, &p.Error, &p.ErrorAt, &p.Seen)
		return p, err
	})
}

// SaveNVDProduct stores the data of a product (err != "": the download failed, the old data is kept); known: the
// NVD returned CVEs for it.
func (s *Store) SaveNVDProduct(ctx context.Context, cpe string, data []byte, known bool, fetchErr string, at time.Time) error {
	if fetchErr != "" {
		_, err := s.pool.Exec(ctx, `UPDATE nvd_products SET error = $2, error_at = $3 WHERE cpe = $1`, cpe, fetchErr, at)
		return err
	}
	if data == nil {
		return errors.New("no data")
	}
	_, err := s.pool.Exec(ctx, `UPDATE nvd_products SET data = $2, fetched_at = $3, error = '', error_at = NULL, seen = seen OR $4
		WHERE cpe = $1`, cpe, data, at, known)
	return err
}

// PurgeNVDProducts removes products no inventory item needed since before.
func (s *Store) PurgeNVDProducts(ctx context.Context, before time.Time) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM nvd_products WHERE wanted_at < $1`, before)
	return err
}
