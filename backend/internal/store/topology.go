// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// Topology walks: how often a device's neighbours are read, and when a walk handed out without a report is
// handed out again.
const (
	TopologyInterval = 30 * time.Minute
	TopologyClaimTTL = 10 * time.Minute
)

// TopologyNeighbor is a neighbour (LLDP, CDP) of an SNMP device, from its last walk.
type TopologyNeighbor struct {
	DeviceID  int64
	Tenant    string
	Device    string
	Site      string
	Protocol  string
	LocalPort string
	ChassisID string
	PortID    string
	PortDesc  string
	SysName   string
	SysDescr  string
	MgmtAddr  string
	SeenAt    time.Time
}

// ClaimTopologyWalks hands out the enabled devices of a collector (” = central collector) of a tenant (” = any)
// whose neighbours are due to be read, and marks them as taken.
func (s *Store) ClaimTopologyWalks(ctx context.Context, tenant, collector string, limit int) ([]Device, error) {
	rows, err := s.pool.Query(ctx, `
		UPDATE devices d SET topology_claimed_at = now()
		FROM tenants t
		WHERE t.id = d.tenant_id AND d.id IN (
			SELECT d2.id FROM devices d2 JOIN tenants t2 ON t2.id = d2.tenant_id
			WHERE d2.enabled AND d2.collector = $2 AND ($1::text = '' OR t2.slug = $1)
			  AND (d2.topology_walked_at IS NULL OR d2.topology_walked_at < now() - make_interval(secs => $3))
			  AND (d2.topology_claimed_at IS NULL OR d2.topology_claimed_at < now() - make_interval(secs => $4))
			ORDER BY d2.topology_walked_at NULLS FIRST, d2.id LIMIT $5
			FOR UPDATE OF d2 SKIP LOCKED)
		RETURNING `+deviceCols, tenant, collector, TopologyInterval.Seconds(), TopologyClaimTTL.Seconds(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Device
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// RecordTopologyWalk replaces a device's neighbours with the result of a walk. After an error the neighbours of
// the last good walk stay until they are older than a day.
func (s *Store) RecordTopologyWalk(ctx context.Context, device int64, walkErr string, neighbors []TopologyNeighbor) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE devices SET topology_walked_at = now(), topology_claimed_at = NULL, topology_error = $2 WHERE id = $1`,
			device, walkErr); err != nil {
			return err
		}
		if walkErr != "" {
			_, err := tx.Exec(ctx, `DELETE FROM topology_neighbors WHERE device_id = $1 AND seen_at < now() - interval '1 day'`, device)
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM topology_neighbors WHERE device_id = $1`, device); err != nil {
			return err
		}
		for _, n := range neighbors {
			if _, err := tx.Exec(ctx, `INSERT INTO topology_neighbors (device_id, protocol, local_port, chassis_id, port_id, port_desc,
				sys_name, sys_descr, mgmt_addr) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
				device, n.Protocol, n.LocalPort, n.ChassisID, n.PortID, n.PortDesc, n.SysName, n.SysDescr, n.MgmtAddr); err != nil {
				return err
			}
		}
		return nil
	})
}

// ListTopologyNeighbors lists the neighbours of enabled devices.
func (s *Store) ListTopologyNeighbors(ctx context.Context) ([]TopologyNeighbor, error) {
	rows, err := s.pool.Query(ctx, `SELECT n.device_id, t.slug, d.name, d.site, n.protocol, n.local_port, n.chassis_id, n.port_id,
		n.port_desc, n.sys_name, n.sys_descr, n.mgmt_addr, n.seen_at
		FROM topology_neighbors n JOIN devices d ON d.id = n.device_id JOIN tenants t ON t.id = d.tenant_id
		WHERE d.enabled ORDER BY t.slug, d.name, n.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TopologyNeighbor{}
	for rows.Next() {
		var n TopologyNeighbor
		if err := rows.Scan(&n.DeviceID, &n.Tenant, &n.Device, &n.Site, &n.Protocol, &n.LocalPort, &n.ChassisID, &n.PortID,
			&n.PortDesc, &n.SysName, &n.SysDescr, &n.MgmtAddr, &n.SeenAt); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// TopologyLink is a link drawn by hand between two systems.
type TopologyLink struct {
	ID        int64     `json:"id"`
	ATenant   string    `json:"aTenant"`
	AHost     string    `json:"aHost"`
	BTenant   string    `json:"bTenant"`
	BHost     string    `json:"bHost"`
	Label     string    `json:"label"`
	CreatedBy string    `json:"createdBy"`
	CreatedAt time.Time `json:"createdAt"`
}

const linkCols = `id, a_tenant, a_host, b_tenant, b_host, label, created_by, created_at`

func scanLink(r rowScanner) (TopologyLink, error) {
	var l TopologyLink
	err := r.Scan(&l.ID, &l.ATenant, &l.AHost, &l.BTenant, &l.BHost, &l.Label, &l.CreatedBy, &l.CreatedAt)
	return l, mapErr(err)
}

func (s *Store) ListTopologyLinks(ctx context.Context) ([]TopologyLink, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+linkCols+` FROM topology_links ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TopologyLink{}
	for rows.Next() {
		l, err := scanLink(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

func (s *Store) TopologyLinkByID(ctx context.Context, id int64) (TopologyLink, error) {
	return scanLink(s.pool.QueryRow(ctx, `SELECT `+linkCols+` FROM topology_links WHERE id = $1`, id))
}

func (s *Store) CreateTopologyLink(ctx context.Context, l TopologyLink) (int64, error) {
	var id int64
	err := s.pool.QueryRow(ctx, `INSERT INTO topology_links (a_tenant, a_host, b_tenant, b_host, label, created_by)
		VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`, l.ATenant, l.AHost, l.BTenant, l.BHost, l.Label, l.CreatedBy).Scan(&id)
	return id, mapErr(err)
}

func (s *Store) DeleteTopologyLink(ctx context.Context, id int64) error {
	return affected(s.pool.Exec(ctx, `DELETE FROM topology_links WHERE id = $1`, id))
}

// TopologyPosition is a pinned node position.
type TopologyPosition struct {
	Node   string
	Tenant string
	X, Y   float64
}

func (s *Store) ListTopologyPositions(ctx context.Context) ([]TopologyPosition, error) {
	rows, err := s.pool.Query(ctx, `SELECT node, tenant, x, y FROM topology_positions ORDER BY node`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TopologyPosition{}
	for rows.Next() {
		var p TopologyPosition
		if err := rows.Scan(&p.Node, &p.Tenant, &p.X, &p.Y); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// SaveTopologyPositions pins (set) and releases (unpin) node positions in one transaction.
func (s *Store) SaveTopologyPositions(ctx context.Context, set []TopologyPosition, unpin []string, by string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		for _, p := range set {
			if _, err := tx.Exec(ctx, `INSERT INTO topology_positions (node, tenant, x, y, updated_by) VALUES ($1, $2, $3, $4, $5)
				ON CONFLICT (node) DO UPDATE SET x = $3, y = $4, updated_by = $5, updated_at = now()`, p.Node, p.Tenant, p.X, p.Y, by); err != nil {
				return err
			}
		}
		if len(unpin) > 0 {
			if _, err := tx.Exec(ctx, `DELETE FROM topology_positions WHERE node = ANY($1)`, unpin); err != nil {
				return err
			}
		}
		return nil
	})
}

// TopologyDismissed returns the dismissed dependency suggestions as "child|parent".
func (s *Store) TopologyDismissed(ctx context.Context) (map[string]bool, error) {
	rows, err := s.pool.Query(ctx, `SELECT child, parent FROM topology_dismissed`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var c, p string
		if err := rows.Scan(&c, &p); err != nil {
			return nil, err
		}
		out[c+"|"+p] = true
	}
	return out, rows.Err()
}

func (s *Store) DismissTopologySuggestion(ctx context.Context, child, parent, tenant, by string) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO topology_dismissed (child, parent, tenant, dismissed_by) VALUES ($1, $2, $3, $4)
		ON CONFLICT (child, parent) DO NOTHING`, child, parent, tenant, by)
	return err
}

// TopologyWalkState is the last walk of a device (for the device list).
type TopologyWalkState struct {
	WalkedAt  *time.Time
	Error     string
	Neighbors int
}

// TopologyWalkStates returns the walk state of every device by ID.
func (s *Store) TopologyWalkStates(ctx context.Context) (map[int64]TopologyWalkState, error) {
	rows, err := s.pool.Query(ctx, `SELECT d.id, d.topology_walked_at, d.topology_error, count(n.id)
		FROM devices d LEFT JOIN topology_neighbors n ON n.device_id = d.id
		WHERE d.enabled GROUP BY d.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]TopologyWalkState{}
	for rows.Next() {
		var id int64
		var st TopologyWalkState
		if err := rows.Scan(&id, &st.WalkedAt, &st.Error, &st.Neighbors); err != nil {
			return nil, err
		}
		out[id] = st
	}
	return out, rows.Err()
}
