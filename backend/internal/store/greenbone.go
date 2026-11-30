// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
)

// ---------- Greenbone / OpenVAS network vulnerability scans ----------

// StaleGreenboneRun: a fetch claimed this long ago without a result is considered lost and handed out again.
const StaleGreenboneRun = 30 * time.Minute

// GreenboneConnection is a Greenbone installation Ironwatch reads scan reports from.
type GreenboneConnection struct {
	ID              int64           `json:"id"`
	Name            string          `json:"name"`
	TenantID        *int64          `json:"tenantId"`
	Tenant          string          `json:"tenant"` // slug ("" = all tenants)
	Collector       string          `json:"collector"`
	Address         string          `json:"address"`
	VerifyTLS       bool            `json:"verifyTls"`
	CA              string          `json:"ca"`
	Secret          []byte          `json:"-"`
	HasSecret       bool            `json:"hasCredentials"`
	TaskFilter      string          `json:"taskFilter"`
	MinQoD          int             `json:"minQod"`
	IntervalMinutes int             `json:"intervalMinutes"`
	Enabled         bool            `json:"enabled"`
	RunStartedAt    *time.Time      `json:"runStartedAt"`
	RunRequested    bool            `json:"runRequested"`
	Running         bool            `json:"running"`
	LastRunAt       *time.Time      `json:"lastRunAt"`
	LastSuccessAt   *time.Time      `json:"lastSuccessAt"`
	LastError       string          `json:"lastError"`
	GMPVersion      string          `json:"gmpVersion"`
	LastReports     json.RawMessage `json:"lastReports"`
	LastResults     int             `json:"lastResults"`
	Truncated       bool            `json:"truncated"`
	CreatedAt       time.Time       `json:"createdAt"`
	// SealSecret (on save) seals the credentials for the row ID; nil keeps the stored ones.
	SealSecret SealFunc `json:"-"`
}

const greenboneFrom = ` FROM greenbone_connections g LEFT JOIN tenants t ON t.id = g.tenant_id `

const greenboneCols = `g.id, g.name, g.tenant_id, COALESCE(t.slug, ''), g.collector, g.address, g.verify_tls, g.ca_pem, g.secret,
	g.secret IS NOT NULL, g.task_filter, g.min_qod, g.interval_minutes, g.enabled, g.run_started_at, g.run_requested,
	g.run_started_at IS NOT NULL AND (g.last_run_at IS NULL OR g.last_run_at < g.run_started_at),
	g.last_run_at, g.last_success_at, g.last_error, g.gmp_version, g.last_reports, g.last_results, g.truncated, g.created_at`

func scanGreenbone(r rowScanner) (GreenboneConnection, error) {
	var g GreenboneConnection
	err := r.Scan(&g.ID, &g.Name, &g.TenantID, &g.Tenant, &g.Collector, &g.Address, &g.VerifyTLS, &g.CA, &g.Secret, &g.HasSecret,
		&g.TaskFilter, &g.MinQoD, &g.IntervalMinutes, &g.Enabled, &g.RunStartedAt, &g.RunRequested, &g.Running, &g.LastRunAt,
		&g.LastSuccessAt, &g.LastError, &g.GMPVersion, &g.LastReports, &g.LastResults, &g.Truncated, &g.CreatedAt)
	if g.Running && g.RunStartedAt != nil && time.Since(*g.RunStartedAt) > StaleGreenboneRun {
		g.Running = false
	}
	return g, mapErr(err)
}

// ListGreenboneConnections lists all connections by name.
func (s *Store) ListGreenboneConnections(ctx context.Context) ([]GreenboneConnection, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+greenboneCols+greenboneFrom+`ORDER BY g.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []GreenboneConnection{}
	for rows.Next() {
		g, err := scanGreenbone(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (s *Store) GreenboneConnectionByID(ctx context.Context, id int64) (GreenboneConnection, error) {
	return scanGreenbone(s.pool.QueryRow(ctx, `SELECT `+greenboneCols+greenboneFrom+`WHERE g.id = $1`, id))
}

// SaveGreenboneConnection creates (ID 0) or updates a connection. Tenant and collector of an existing connection do
// not change.
func (s *Store) SaveGreenboneConnection(ctx context.Context, g GreenboneConnection) (int64, error) {
	if g.ID == 0 {
		id, err := s.newID(ctx, TableGreenbone)
		if err != nil {
			return 0, err
		}
		secret, err := sealWith(g.SealSecret, id, g.Secret)
		if err != nil {
			return 0, err
		}
		_, err = s.pool.Exec(ctx, `
			INSERT INTO greenbone_connections (id, name, tenant_id, collector, address, verify_tls, ca_pem, secret, task_filter,
				min_qod, interval_minutes, enabled, run_requested)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, true)`,
			id, g.Name, g.TenantID, g.Collector, g.Address, g.VerifyTLS, g.CA, secret, g.TaskFilter, g.MinQoD, g.IntervalMinutes, g.Enabled)
		return id, mapErr(err)
	}
	secret, err := sealWith(g.SealSecret, g.ID, nil)
	if err != nil {
		return 0, err
	}
	return g.ID, affected(s.pool.Exec(ctx, `
		UPDATE greenbone_connections SET name = $2, address = $3, verify_tls = $4, ca_pem = $5, secret = COALESCE($6, secret),
			task_filter = $7, min_qod = $8, interval_minutes = $9, enabled = $10, run_requested = true
		WHERE id = $1`, g.ID, g.Name, g.Address, g.VerifyTLS, g.CA, secret, g.TaskFilter, g.MinQoD, g.IntervalMinutes, g.Enabled))
}

func (s *Store) DeleteGreenboneConnection(ctx context.Context, id int64) error {
	return affected(s.pool.Exec(ctx, `DELETE FROM greenbone_connections WHERE id = $1`, id))
}

// RequestGreenboneRun makes the connection fetch the reports at the next opportunity (about a minute).
func (s *Store) RequestGreenboneRun(ctx context.Context, id int64) error {
	return affected(s.pool.Exec(ctx, `UPDATE greenbone_connections SET run_requested = true WHERE id = $1`, id))
}

const greenboneDue = `g.enabled AND g.secret IS NOT NULL
	AND (g.run_requested OR g.run_started_at IS NULL OR g.run_started_at < now() - make_interval(mins => g.interval_minutes)
		OR (g.run_started_at < $1 AND (g.last_run_at IS NULL OR g.last_run_at < g.run_started_at)))`

// ClaimGreenboneRuns hands the due fetches of a reader to it: the core (tenant and collector "") or the runner of a
// site collector. The start is recorded, so a fetch is handed out once.
func (s *Store) ClaimGreenboneRuns(ctx context.Context, tenant, collector string) ([]GreenboneConnection, error) {
	rows, err := s.pool.Query(ctx, `
		UPDATE greenbone_connections g SET run_started_at = now(), run_requested = false
		WHERE `+greenboneDue+` AND g.collector = $3
			AND ($3 = '' OR g.tenant_id = (SELECT id FROM tenants WHERE slug = $2))
		RETURNING g.id`, time.Now().Add(-StaleGreenboneRun), tenant, collector)
	if err != nil {
		return nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return nil, err
	}
	out := make([]GreenboneConnection, 0, len(ids))
	for _, id := range ids {
		g, err := s.GreenboneConnectionByID(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, nil
}

// GreenboneFindingInput is a result of a report, checked and matched to a system by the caller.
type GreenboneFindingInput struct {
	IP, Port, OID, Hostname, Name string
	Severity                      string
	Score                         float64
	QoD                           int
	CVEs                          []string
	Solution, SolutionType, Task  string
	GreenboneMatch
}

// GreenboneMatch is the system a finding belongs to and who may see it.
type GreenboneMatch struct {
	Tenant     string `json:"tenant"`
	SystemKind string `json:"systemKind"`
	SystemID   int64  `json:"systemId"`
	System     string `json:"system"`
	Site       string `json:"site"`
	Ambiguous  bool   `json:"ambiguous"`
}

// GreenboneOutcome is the outcome of one fetch.
type GreenboneOutcome struct {
	Error      string
	GMPVersion string
	Reports    json.RawMessage
	Truncated  bool
	Findings   []GreenboneFindingInput
}

// RecordGreenbone stores the outcome of a fetch. A successful fetch replaces the findings (results no longer in the
// reports go, unless the fetch was truncated); a failed one only records the error and keeps them.
func (s *Store) RecordGreenbone(ctx context.Context, id int64, o GreenboneOutcome) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if o.Error != "" {
			return affected(tx.Exec(ctx, `UPDATE greenbone_connections SET last_run_at = now(), last_error = $2 WHERE id = $1`, id, o.Error))
		}
		var now time.Time
		if err := tx.QueryRow(ctx, `SELECT now()`).Scan(&now); err != nil {
			return err
		}
		b := &pgx.Batch{}
		for _, f := range o.Findings {
			cves := f.CVEs
			if cves == nil {
				cves = []string{}
			}
			b.Queue(`
				INSERT INTO greenbone_findings (connection, ip, port, oid, hostname, name, severity, score, qod, cves, solution,
					solution_type, task, tenant, system_kind, system_id, system, site, ambiguous, first_seen, last_seen)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $20)
				ON CONFLICT (connection, ip, port, oid) DO UPDATE SET hostname = $5, name = $6, severity = $7, score = $8, qod = $9,
					cves = $10, solution = $11, solution_type = $12, task = $13, tenant = $14, system_kind = $15, system_id = $16,
					system = $17, site = $18, ambiguous = $19, last_seen = $20`,
				id, f.IP, f.Port, f.OID, f.Hostname, f.Name, f.Severity, f.Score, f.QoD, cves, f.Solution, f.SolutionType, f.Task,
				f.Tenant, f.SystemKind, f.SystemID, f.System, f.Site, f.Ambiguous, now)
		}
		if err := tx.SendBatch(ctx, b).Close(); err != nil {
			return err
		}
		// a truncated import does not show what is gone (the left-out results may still be there): keep the rest
		if !o.Truncated {
			if _, err := tx.Exec(ctx, `DELETE FROM greenbone_findings WHERE connection = $1 AND last_seen < $2`, id, now); err != nil {
				return err
			}
		}
		reports := o.Reports
		if len(reports) == 0 {
			reports = json.RawMessage("[]")
		}
		return affected(tx.Exec(ctx, `
			UPDATE greenbone_connections SET last_run_at = $2, last_success_at = $2, last_error = '', gmp_version = $3,
				last_reports = $4, last_results = $5, truncated = $6
			WHERE id = $1`, id, now, o.GMPVersion, reports, len(o.Findings), o.Truncated))
	})
}

// GreenboneHostKey is a scanned host of a connection with its current match (for matching again when systems change).
type GreenboneHostKey struct {
	Connection   int64
	ConnTenant   string // slug of the connection's tenant ("" = all)
	Collector    string
	IP, Hostname string
	GreenboneMatch
}

// GreenboneHostKeys lists the distinct scanned hosts of all connections.
func (s *Store) GreenboneHostKeys(ctx context.Context) ([]GreenboneHostKey, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT f.connection, COALESCE(t.slug, ''), g.collector, f.ip, f.hostname, f.tenant, f.system_kind, f.system_id,
			f.system, f.site, f.ambiguous
		FROM greenbone_findings f JOIN greenbone_connections g ON g.id = f.connection LEFT JOIN tenants t ON t.id = g.tenant_id
		ORDER BY 1, 4, 5`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (GreenboneHostKey, error) {
		var k GreenboneHostKey
		err := r.Scan(&k.Connection, &k.ConnTenant, &k.Collector, &k.IP, &k.Hostname, &k.Tenant, &k.SystemKind, &k.SystemID,
			&k.System, &k.Site, &k.Ambiguous)
		return k, err
	})
}

// SetGreenboneMatch changes the match of all findings of a scanned host.
func (s *Store) SetGreenboneMatch(ctx context.Context, k GreenboneHostKey) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE greenbone_findings SET tenant = $4, system_kind = $5, system_id = $6, system = $7, site = $8, ambiguous = $9
		WHERE connection = $1 AND ip = $2 AND hostname = $3`,
		k.Connection, k.IP, k.Hostname, k.Tenant, k.SystemKind, k.SystemID, k.System, k.Site, k.Ambiguous)
	return err
}

// GreenboneFinding is a stored finding.
type GreenboneFinding struct {
	ID           int64     `json:"id"`
	Connection   int64     `json:"connection"`
	IP           string    `json:"ip"`
	Port         string    `json:"port"`
	OID          string    `json:"oid"`
	Hostname     string    `json:"hostname"`
	Name         string    `json:"name"`
	Severity     string    `json:"severity"`
	Score        float64   `json:"score"`
	QoD          int       `json:"qod"`
	CVEs         []string  `json:"cves"`
	Solution     string    `json:"solution"`
	SolutionType string    `json:"solutionType"`
	Task         string    `json:"task"`
	FirstSeen    time.Time `json:"firstSeen"`
	LastSeen     time.Time `json:"lastSeen"`
	GreenboneMatch
}

// GreenboneFindingQuery selects findings. Tenants nil = all (administrators of all tenants), else only findings of
// these tenants. KEV: CVEs in the KEV catalogue (ordered first). CVEs nil = any, else findings with one of them.
type GreenboneFindingQuery struct {
	Tenants    []string
	Tenant     string // with SystemKind/SystemID: one system
	SystemKind string
	SystemID   int64
	Severities []string
	CVEs       []string
	KEV        []string
	Text       string
	// Unmatched: only findings without a system; Matched: only with one
	Unmatched, Matched bool
	// Alerting: high or critical, or with a CVE in KEV
	Alerting   bool
	BySeverity bool
	Limit      int
}

// GreenboneFindings returns the findings matching q (at most q.Limit) and the number of all matching ones: exploited
// first (unless BySeverity), then by severity and score.
func (s *Store) GreenboneFindings(ctx context.Context, q GreenboneFindingQuery) ([]GreenboneFinding, int, error) {
	if (q.CVEs != nil && len(q.CVEs) == 0) || (q.Tenants != nil && len(q.Tenants) == 0) {
		return []GreenboneFinding{}, 0, nil
	}
	if q.Limit <= 0 {
		q.Limit = 500
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, connection, ip, port, oid, hostname, name, severity, score, qod, cves, solution, solution_type, task,
			first_seen, last_seen, tenant, system_kind, system_id, system, site, ambiguous, count(*) OVER ()
		FROM greenbone_findings
		WHERE ($1::text[] IS NULL OR tenant = ANY($1))
			AND ($2 = '' OR (tenant = $2 AND system_kind = $3 AND system_id = $4))
			AND (cardinality($5::text[]) = 0 OR severity = ANY($5))
			AND ($6::text[] IS NULL OR cves && $6)
			AND ($7 = '' OR name ILIKE '%' || $7 || '%' OR ip ILIKE '%' || $7 || '%' OR hostname ILIKE '%' || $7 || '%'
				OR system ILIKE '%' || $7 || '%' OR array_to_string(cves, ' ') ILIKE '%' || $7 || '%')
			AND (NOT $8 OR system_kind = '')
			AND (NOT $9 OR system_kind <> '')
			AND (NOT $10 OR severity IN ('critical', 'high') OR cves && $11::text[])
		ORDER BY (NOT $12 AND cves && $11::text[]) DESC,
			CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
			score DESC, tenant, system, ip, port, oid
		LIMIT $13`, q.Tenants, q.Tenant, q.SystemKind, q.SystemID, nonNilStrings(q.Severities), q.CVEs, q.Text, q.Unmatched,
		q.Matched, q.Alerting, nonNilStrings(q.KEV), q.BySeverity, q.Limit)
	if err != nil {
		return nil, 0, err
	}
	total := 0
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (GreenboneFinding, error) {
		var f GreenboneFinding
		err := r.Scan(&f.ID, &f.Connection, &f.IP, &f.Port, &f.OID, &f.Hostname, &f.Name, &f.Severity, &f.Score, &f.QoD, &f.CVEs,
			&f.Solution, &f.SolutionType, &f.Task, &f.FirstSeen, &f.LastSeen, &f.Tenant, &f.SystemKind, &f.SystemID, &f.System,
			&f.Site, &f.Ambiguous, &total)
		if f.CVEs == nil {
			f.CVEs = []string{}
		}
		return f, err
	})
	return out, total, err
}

// GreenboneHostFinding is a finding on an agent host, for the security score.
type GreenboneHostFinding struct {
	Tenant, Host, Severity, Name string
	CVEs                         []string
}

// GreenboneHostFindings lists, without limit, the findings of enabled connections matched to agent hosts.
func (s *Store) GreenboneHostFindings(ctx context.Context) ([]GreenboneHostFinding, error) {
	rows, err := s.pool.Query(ctx, `SELECT f.tenant, f.system, f.severity, f.name, f.cves
		FROM greenbone_findings f JOIN greenbone_connections g ON g.id = f.connection
		WHERE g.enabled AND f.system_kind = 'host' ORDER BY f.tenant, f.system`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (GreenboneHostFinding, error) {
		var f GreenboneHostFinding
		err := r.Scan(&f.Tenant, &f.Host, &f.Severity, &f.Name, &f.CVEs)
		return f, err
	})
}

// GreenboneCoveredTenants returns the tenants whose systems an enabled connection with a successful import covers:
// the tenant of a tenant connection, and for connections for all tenants the tenants their findings belong to.
func (s *Store) GreenboneCoveredTenants(ctx context.Context) (map[string]bool, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT t.slug FROM greenbone_connections g JOIN tenants t ON t.id = g.tenant_id
		WHERE g.enabled AND g.last_success_at IS NOT NULL
		UNION
		SELECT DISTINCT f.tenant FROM greenbone_findings f JOIN greenbone_connections g ON g.id = f.connection
		WHERE g.enabled AND g.last_success_at IS NOT NULL AND g.tenant_id IS NULL AND f.tenant <> ''`)
	if err != nil {
		return nil, err
	}
	list, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, t := range list {
		out[t] = true
	}
	return out, nil
}

// GreenboneCVEs returns the distinct CVE IDs of all findings (for the threat intelligence data).
func (s *Store) GreenboneCVEs(ctx context.Context) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT unnest(cves) AS cve FROM greenbone_findings ORDER BY cve`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// GreenboneCounts counts the findings per severity for the given tenants (nil = all), matched to a system or not.
func (s *Store) GreenboneCounts(ctx context.Context, tenants []string) (matched, unmatched map[string]int, err error) {
	matched, unmatched = map[string]int{}, map[string]int{}
	if tenants != nil && len(tenants) == 0 {
		return matched, unmatched, nil
	}
	rows, err := s.pool.Query(ctx, `
		SELECT system_kind <> '', severity, count(*) FROM greenbone_findings
		WHERE $1::text[] IS NULL OR tenant = ANY($1) GROUP BY 1, 2`, tenants)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var m bool
		var sev string
		var n int
		if err := rows.Scan(&m, &sev, &n); err != nil {
			return nil, nil, err
		}
		if m {
			matched[sev] = n
		} else {
			unmatched[sev] = n
		}
	}
	return matched, unmatched, rows.Err()
}
