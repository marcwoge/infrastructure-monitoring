// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// ---------- network discovery ----------

// StaleDiscoveryRun: a run claimed this long ago without a report is considered lost (the runner gives up after
// 3 hours and retries its report for a while).
const StaleDiscoveryRun = 4 * time.Hour

// DiscoverySite is the discovery configuration of a site collector.
type DiscoverySite struct {
	ID            int64      `json:"id"`
	TenantID      int64      `json:"tenantId"`
	Tenant        string     `json:"tenant"` // slug
	Collector     string     `json:"collector"`
	Enabled       bool       `json:"enabled"`
	Subnets       []string   `json:"subnets"`
	Exclude       []string   `json:"exclude"`
	Ports         []int      `json:"ports"`
	Rate          int        `json:"rate"`
	IntervalHours int        `json:"intervalHours"`
	Secret        []byte     `json:"-"`
	HasSecret     bool       `json:"hasSnmp"`
	AlertUnknown  bool       `json:"alertUnknown"`
	RunStartedAt  *time.Time `json:"runStartedAt"`
	RunRequested  bool       `json:"runRequested"`
	// Running: claimed and not reported yet; RunLost: so for longer than StaleDiscoveryRun (no report will come)
	Running        bool       `json:"running"`
	RunLost        bool       `json:"runLost"`
	LastRunAt      *time.Time `json:"lastRunAt"`
	LastCompleteAt *time.Time `json:"lastCompleteAt"`
	LastScanned    int        `json:"lastScanned"`
	LastFound      int        `json:"lastFound"`
	LastError      string     `json:"lastError"`
	CreatedAt      time.Time  `json:"createdAt"`
	// SealSecret (on save) seals the credentials for the row ID; nil keeps the stored ones.
	SealSecret SealFunc `json:"-"`
}

const discoveryFrom = ` FROM discovery_sites s JOIN tenants t ON t.id = s.tenant_id `

const discoverySiteCols = `s.id, s.tenant_id, t.slug, s.collector, s.enabled, s.subnets, s.exclude, s.ports, s.rate, s.interval_hours,
	s.secret, s.secret IS NOT NULL, s.alert_unknown, s.run_started_at, s.run_requested,
	s.run_started_at IS NOT NULL AND (s.last_run_at IS NULL OR s.last_run_at < s.run_started_at),
	s.last_run_at, s.last_complete_at, s.last_scanned, s.last_found, s.last_error, s.created_at`

func scanDiscoverySite(r rowScanner) (DiscoverySite, error) {
	var d DiscoverySite
	var ports []int32
	err := r.Scan(&d.ID, &d.TenantID, &d.Tenant, &d.Collector, &d.Enabled, &d.Subnets, &d.Exclude, &ports, &d.Rate,
		&d.IntervalHours, &d.Secret, &d.HasSecret, &d.AlertUnknown, &d.RunStartedAt, &d.RunRequested, &d.Running,
		&d.LastRunAt, &d.LastCompleteAt, &d.LastScanned, &d.LastFound, &d.LastError, &d.CreatedAt)
	d.Ports = make([]int, len(ports))
	for i, p := range ports {
		d.Ports[i] = int(p)
	}
	if d.Subnets == nil {
		d.Subnets = []string{}
	}
	if d.Exclude == nil {
		d.Exclude = []string{}
	}
	if d.Running && d.RunStartedAt != nil && time.Since(*d.RunStartedAt) > StaleDiscoveryRun {
		d.Running, d.RunLost = false, true
	}
	return d, mapErr(err)
}

// ListDiscoverySites lists all sites (ordered by tenant and collector).
func (s *Store) ListDiscoverySites(ctx context.Context) ([]DiscoverySite, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+discoverySiteCols+discoveryFrom+`ORDER BY t.slug, s.collector`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DiscoverySite{}
	for rows.Next() {
		d, err := scanDiscoverySite(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) DiscoverySiteByID(ctx context.Context, id int64) (DiscoverySite, error) {
	return scanDiscoverySite(s.pool.QueryRow(ctx, `SELECT `+discoverySiteCols+discoveryFrom+`WHERE s.id = $1`, id))
}

// SaveDiscoverySite creates (ID 0) or updates a site; tenant and collector of an existing site do not change.
func (s *Store) SaveDiscoverySite(ctx context.Context, d DiscoverySite) (int64, error) {
	if d.Subnets == nil {
		d.Subnets = []string{}
	}
	if d.Exclude == nil {
		d.Exclude = []string{}
	}
	if d.Ports == nil {
		d.Ports = []int{}
	}
	if d.ID == 0 {
		id, err := s.newID(ctx, TableDiscovery)
		if err != nil {
			return 0, err
		}
		secret, err := sealWith(d.SealSecret, id, d.Secret)
		if err != nil {
			return 0, err
		}
		_, err = s.pool.Exec(ctx, `
			INSERT INTO discovery_sites (id, tenant_id, collector, enabled, subnets, exclude, ports, rate, interval_hours, secret, alert_unknown)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
			id, d.TenantID, d.Collector, d.Enabled, d.Subnets, d.Exclude, d.Ports, d.Rate, d.IntervalHours, secret, d.AlertUnknown)
		return id, mapErr(err)
	}
	secret, err := sealWith(d.SealSecret, d.ID, nil)
	if err != nil {
		return 0, err
	}
	return d.ID, affected(s.pool.Exec(ctx, `
		UPDATE discovery_sites SET enabled = $2, subnets = $3, exclude = $4, ports = $5, rate = $6, interval_hours = $7,
			secret = COALESCE($8, secret), alert_unknown = $9
		WHERE id = $1`, d.ID, d.Enabled, d.Subnets, d.Exclude, d.Ports, d.Rate, d.IntervalHours, secret, d.AlertUnknown))
}

// ClearDiscoveryCredentials removes the SNMP credentials of a site.
func (s *Store) ClearDiscoveryCredentials(ctx context.Context, id int64) error {
	return affected(s.pool.Exec(ctx, `UPDATE discovery_sites SET secret = NULL WHERE id = $1`, id))
}

func (s *Store) DeleteDiscoverySite(ctx context.Context, id int64) error {
	return affected(s.pool.Exec(ctx, `DELETE FROM discovery_sites WHERE id = $1`, id))
}

// RequestDiscoveryRun makes the site's collector start a run at its next check (about a minute).
func (s *Store) RequestDiscoveryRun(ctx context.Context, id int64) error {
	return affected(s.pool.Exec(ctx, `UPDATE discovery_sites SET run_requested = true WHERE id = $1`, id))
}

// ClaimDiscoveryRun hands the due run of a collector's site to it: enabled, with ranges, and requested, or the
// interval since the last start has passed, or the last run was lost (no report within StaleDiscoveryRun). The
// start is recorded, so the run is handed out once.
func (s *Store) ClaimDiscoveryRun(ctx context.Context, tenant, collector string) (DiscoverySite, bool, error) {
	var id int64
	err := s.pool.QueryRow(ctx, `
		UPDATE discovery_sites s SET run_started_at = now(), run_requested = false
		FROM tenants t
		WHERE t.id = s.tenant_id AND t.slug = $1 AND s.collector = $2 AND s.enabled AND cardinality(s.subnets) > 0
			AND (s.run_requested OR s.run_started_at IS NULL OR s.run_started_at < now() - make_interval(hours => s.interval_hours)
				OR (s.run_started_at < $3 AND (s.last_run_at IS NULL OR s.last_run_at < s.run_started_at)))
		RETURNING s.id`, tenant, collector, time.Now().Add(-StaleDiscoveryRun)).Scan(&id)
	if err = mapErr(err); err == ErrNotFound {
		return DiscoverySite{}, false, nil
	}
	if err != nil {
		return DiscoverySite{}, false, err
	}
	d, err := s.DiscoverySiteByID(ctx, id)
	return d, err == nil, err
}

// DiscoveredInput is a device of a report, checked by the caller.
type DiscoveredInput struct {
	IP, MAC, Vendor, Hostname string
	// RandomMAC: the MAC address is locally administered (it may change); the address identifies the device
	RandomMAC           bool
	Ports               []int
	SNMPName, SNMPDescr string
	SNMPObjectID        string
}

// Ident is what identifies the device: its MAC address, or its IP address when it has none or a randomised one.
func (d DiscoveredInput) Ident() string {
	if d.MAC == "" || d.RandomMAC {
		return "ip:" + d.IP
	}
	return d.MAC
}

// discoveredRetention: devices not reviewed and not seen for this long are removed.
const discoveredRetention = 90 * 24 * time.Hour

// RecordDiscovery stores a report: the devices found and the outcome of the run (complete = not cut short). A field
// the run could not read (e.g. SNMP timed out) keeps its previous value.
func (s *Store) RecordDiscovery(ctx context.Context, site int64, scanned int, runErr string, complete bool, devices []DiscoveredInput) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		b := &pgx.Batch{}
		for _, d := range devices {
			ports := d.Ports
			if ports == nil {
				ports = []int{}
			}
			b.Queue(`
				INSERT INTO discovered_devices AS d (site, ident, ip, mac, random_mac, vendor, hostname, ports, snmp_name, snmp_descr, snmp_oid)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
				ON CONFLICT (site, ident) DO UPDATE SET ip = EXCLUDED.ip, ports = EXCLUDED.ports, last_seen = now(),
					mac = COALESCE(NULLIF(EXCLUDED.mac, ''), d.mac),
					random_mac = EXCLUDED.random_mac OR (EXCLUDED.mac = '' AND d.random_mac),
					vendor = COALESCE(NULLIF(EXCLUDED.vendor, ''), d.vendor),
					hostname = COALESCE(NULLIF(EXCLUDED.hostname, ''), d.hostname),
					snmp_name = COALESCE(NULLIF(EXCLUDED.snmp_name, ''), d.snmp_name),
					snmp_descr = COALESCE(NULLIF(EXCLUDED.snmp_descr, ''), d.snmp_descr),
					snmp_oid = COALESCE(NULLIF(EXCLUDED.snmp_oid, ''), d.snmp_oid)`,
				site, d.Ident(), d.IP, d.MAC, d.RandomMAC, d.Vendor, d.Hostname, ports, d.SNMPName, d.SNMPDescr, d.SNMPObjectID)
		}
		if err := tx.SendBatch(ctx, b).Close(); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM discovered_devices WHERE site = $1 AND status = 'new' AND last_seen < $2`,
			site, time.Now().Add(-discoveredRetention)); err != nil {
			return err
		}
		return affected(tx.Exec(ctx, `
			UPDATE discovery_sites SET last_run_at = now(), last_scanned = $2, last_found = $3, last_error = $4,
				last_complete_at = CASE WHEN $5 THEN now() ELSE last_complete_at END
			WHERE id = $1`,
			site, scanned, len(devices), runErr, complete))
	})
}

// DiscoveredDevice is a device found by network discovery.
type DiscoveredDevice struct {
	ID        int64      `json:"id"`
	Site      int64      `json:"site"`
	Tenant    string     `json:"tenant"`
	Collector string     `json:"collector"`
	Ident     string     `json:"ident"`
	IP        string     `json:"ip"`
	MAC       string     `json:"mac"`
	RandomMAC bool       `json:"randomMac"`
	Vendor    string     `json:"vendor"`
	Hostname  string     `json:"hostname"`
	Ports     []int      `json:"ports"`
	SNMPName  string     `json:"snmpName"`
	SNMPDescr string     `json:"snmpDescr"`
	SNMPOID   string     `json:"snmpObjectId"`
	FirstSeen time.Time  `json:"firstSeen"`
	LastSeen  time.Time  `json:"lastSeen"`
	Status    string     `json:"status"`
	StatusBy  string     `json:"statusBy"`
	StatusAt  *time.Time `json:"statusAt"`
	// InLastRun: found by the site's last complete run, or by a later run that was cut short.
	InLastRun bool `json:"inLastRun"`
}

const discoveredCols = `d.id, d.site, t.slug, s.collector, d.ident, d.ip, d.mac, d.random_mac, d.vendor, d.hostname, d.ports,
	d.snmp_name, d.snmp_descr, d.snmp_oid, d.first_seen, d.last_seen, d.status, d.status_by, d.status_at,
	COALESCE(d.last_seen >= COALESCE(s.last_complete_at, s.last_run_at), false)`

const discoveredFrom = ` FROM discovered_devices d JOIN discovery_sites s ON s.id = d.site JOIN tenants t ON t.id = s.tenant_id `

func scanDiscovered(r rowScanner) (DiscoveredDevice, error) {
	var d DiscoveredDevice
	var ports []int32
	err := r.Scan(&d.ID, &d.Site, &d.Tenant, &d.Collector, &d.Ident, &d.IP, &d.MAC, &d.RandomMAC, &d.Vendor, &d.Hostname,
		&ports, &d.SNMPName, &d.SNMPDescr, &d.SNMPOID, &d.FirstSeen, &d.LastSeen, &d.Status, &d.StatusBy, &d.StatusAt, &d.InLastRun)
	d.Ports = make([]int, len(ports))
	for i, p := range ports {
		d.Ports[i] = int(p)
	}
	return d, mapErr(err)
}

// DiscoveredQuery filters the device list.
type DiscoveredQuery struct {
	Site int64 // 0 = all sites
	// Tenants restricts the list (nil = all tenants)
	Tenants []string
	// AlertingOnly: sites with the alert switched on, status new, seen within two intervals of the site (plus an
	// hour), so a device that misses one run (switched off, run cut short) keeps its alert
	AlertingOnly bool
	// SeenSince leaves out devices not seen since then (zero = all)
	SeenSince time.Time
}

// ListDiscovered lists devices found (ordered by tenant, collector and address).
func (s *Store) ListDiscovered(ctx context.Context, q DiscoveredQuery) ([]DiscoveredDevice, error) {
	where := `WHERE ($1 = 0 OR d.site = $1) AND ($2::text[] IS NULL OR t.slug = ANY($2)) AND ($3::timestamptz IS NULL OR d.last_seen >= $3)`
	if q.AlertingOnly {
		where += ` AND s.alert_unknown AND s.enabled AND d.status = 'new'
			AND d.last_seen >= now() - make_interval(hours => 2 * s.interval_hours + 1)`
	}
	var seenSince *time.Time
	if !q.SeenSince.IsZero() {
		seenSince = &q.SeenSince
	}
	rows, err := s.pool.Query(ctx, `SELECT `+discoveredCols+discoveredFrom+where+` ORDER BY t.slug, s.collector, inet(d.ip), d.id`,
		q.Site, q.Tenants, seenSince)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DiscoveredDevice{}
	for rows.Next() {
		d, err := scanDiscovered(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) DiscoveredByID(ctx context.Context, id int64) (DiscoveredDevice, error) {
	return scanDiscovered(s.pool.QueryRow(ctx, `SELECT `+discoveredCols+discoveredFrom+`WHERE d.id = $1`, id))
}

// SetDiscoveredStatus marks a device as new, ignored or known.
func (s *Store) SetDiscoveredStatus(ctx context.Context, id int64, status, by string) error {
	return affected(s.pool.Exec(ctx, `UPDATE discovered_devices SET status = $2, status_by = $3, status_at = now() WHERE id = $1`,
		id, status, by))
}

// MarkDiscoveredKnown marks all new devices of a site as known (after reviewing the first run); it returns their number.
func (s *Store) MarkDiscoveredKnown(ctx context.Context, site int64, by string) (int64, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE discovered_devices SET status = 'known', status_by = $2, status_at = now()
		WHERE site = $1 AND status = 'new'`, site, by)
	return tag.RowsAffected(), mapErr(err)
}
