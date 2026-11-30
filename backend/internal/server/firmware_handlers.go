// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"errors"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"ironwatch/internal/firmware"
	"ironwatch/internal/store"
	"ironwatch/internal/threatintel"
)

// firmwareStatus is the matcher's state; its counters cover all tenants, so users restricted to some tenants see only
// whether matching is on and when it last ran.
func (s *Server) firmwareStatus(r *http.Request) firmware.Status {
	st := s.opt.Firmware.Status()
	if !requestScope(r).all {
		return firmware.Status{Enabled: st.Enabled, APIKey: st.APIKey, LastRun: st.LastRun}
	}
	return st
}

// Device firmware: the inventory extension packages report (manifest section device.inventory) and the
// vulnerabilities the firmware matcher found for it in the NVD (package firmware).

// inventoryView adds the system page and the exploited CVEs to an inventory item.
type inventoryView struct {
	store.InventoryRecord
	HostID    int64    `json:"hostId,omitempty"`
	Exploited []string `json:"exploited"` // CVEs in the KEV catalogue
}

// firmwareFindingRow is one firmware vulnerability, shaped like the security module's and the images' rows.
type firmwareFindingRow struct {
	store.FirmwareVuln
	Item  inventoryView    `json:"item"`
	Intel threatintel.Info `json:"intel"`
}

func (s *Server) inventoryViews(list []store.InventoryRecord, ids map[string]int64) []inventoryView {
	out := make([]inventoryView, 0, len(list))
	for _, it := range list {
		ex := s.opt.ThreatIntel.Exploited(it.CVEs)
		if ex == nil {
			ex = []string{}
		}
		out = append(out, inventoryView{InventoryRecord: it, HostID: ids[it.Tenant+"|"+strings.ToLower(it.Host)], Exploited: ex})
	}
	return out
}

// GET /api/v1/security/firmware – the device inventory with the number of vulnerabilities per item.
func (s *Server) listFirmware(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	sc := requestScope(r)
	q := store.InventoryQuery{}
	if !sc.all {
		q.Tenants = sc.list()
	}
	list, err := s.opt.Store.ListInventory(ctx, q)
	if err != nil {
		s.internalError(w, err)
		return
	}
	ids, err := s.hostIDs(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": s.inventoryViews(list, ids), "status": s.firmwareStatus(r),
		"intel": s.opt.ThreatIntel.Status()})
}

// GET /api/v1/security/firmware/vulnerabilities?tenant=&host=&vendor=&severity=&q=&exploited=1&sort=&limit= – firmware
// vulnerabilities, exploited first, then EPSS, severity and CVSS (sort=severity: severity and CVSS only).
func (s *Server) firmwareVulnerabilities(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	sc := requestScope(r)
	q := r.URL.Query()
	fq := store.FirmwareFindingQuery{Text: strings.TrimSpace(q.Get("q")), Vendor: strings.TrimSpace(q.Get("vendor")), Limit: 200}
	if !sc.all {
		fq.Tenants = sc.list()
	}
	if n, err := strconv.Atoi(q.Get("limit")); err == nil && n > 0 && n <= 500 {
		fq.Limit = n
	}
	// a system by name, in one tenant or (without tenant) in all visible ones
	fq.Tenant, fq.Host = strings.TrimSpace(q.Get("tenant")), strings.TrimSpace(q.Get("host"))
	for _, sev := range strings.Split(q.Get("severity"), ",") {
		if sev = strings.ToLower(strings.TrimSpace(sev)); sev != "" {
			fq.Severities = append(fq.Severities, sev)
		}
	}
	byPriority := q.Get("sort") != "severity"
	fq.BySeverity = !byPriority
	exploitedOnly := q.Get("exploited") == "1"
	if (byPriority || exploitedOnly) && s.opt.ThreatIntel.Status().KEVCount > 0 {
		all, err := s.opt.Store.FirmwareCVEs(ctx)
		if err != nil {
			s.internalError(w, err)
			return
		}
		kev := s.opt.ThreatIntel.Exploited(all)
		if byPriority {
			fq.KEV = kev
		}
		if exploitedOnly {
			fq.CVEs = kev
		}
	}
	if exploitedOnly {
		if fq.CVEs == nil {
			fq.CVEs = []string{}
		}
		fq.Severities = nil
	}
	list, total, err := s.opt.Store.FirmwareFindings(ctx, fq)
	if err != nil {
		s.internalError(w, err)
		return
	}
	ids, err := s.hostIDs(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	out := make([]firmwareFindingRow, 0, len(list))
	for _, f := range list {
		f.Score = math.Round(f.Score*10) / 10
		out = append(out, firmwareFindingRow{FirmwareVuln: f.FirmwareVuln, Intel: s.opt.ThreatIntel.Lookup(f.CVE),
			Item: inventoryView{InventoryRecord: f.Item, HostID: ids[f.Item.Tenant+"|"+strings.ToLower(f.Item.Host)], Exploited: []string{}}})
	}
	if byPriority {
		sort.SliceStable(out, func(i, j int) bool { return firmwarePriorityLess(out[i], out[j]) })
	}
	writeJSON(w, http.StatusOK, map[string]any{"vulnerabilities": out, "total": total, "intel": s.opt.ThreatIntel.Status(),
		"status": s.firmwareStatus(r)})
}

// firmwarePriorityLess orders like priorityLess: exploited, EPSS, severity, CVSS.
func firmwarePriorityLess(a, b firmwareFindingRow) bool {
	if a.Intel.KEV != b.Intel.KEV {
		return a.Intel.KEV
	}
	if a.Intel.EPSS != b.Intel.EPSS {
		return a.Intel.EPSS > b.Intel.EPSS
	}
	if sevRank[a.Severity] != sevRank[b.Severity] {
		return sevRank[a.Severity] < sevRank[b.Severity]
	}
	return a.Score > b.Score
}

// GET /api/v1/hosts/{id}/firmware – inventory, firmware changes and vulnerabilities of one system.
func (s *Server) hostFirmware(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	host, err := s.opt.Store.HostByID(ctx, id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !requestScope(r).allows(host.Tenant)) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	list, err := s.opt.Store.ListInventory(ctx, store.InventoryQuery{Tenant: host.Tenant, Host: host.Host})
	if err != nil {
		s.internalError(w, err)
		return
	}
	history, err := s.opt.Store.FirmwareHistory(ctx, host.Tenant, host.Host, 50)
	if err != nil {
		s.internalError(w, err)
		return
	}
	vulns := []firmwareFindingRow{}
	if len(list) > 0 {
		found, _, err := s.opt.Store.FirmwareFindings(ctx, store.FirmwareFindingQuery{Tenant: host.Tenant, Host: host.Host, BySeverity: true, Limit: 500})
		if err != nil {
			s.internalError(w, err)
			return
		}
		for _, f := range found {
			f.Score = math.Round(f.Score*10) / 10
			vulns = append(vulns, firmwareFindingRow{FirmwareVuln: f.FirmwareVuln, Intel: s.opt.ThreatIntel.Lookup(f.CVE),
				Item: inventoryView{InventoryRecord: f.Item, HostID: id, Exploited: []string{}}})
		}
		sort.SliceStable(vulns, func(i, j int) bool { return firmwarePriorityLess(vulns[i], vulns[j]) })
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": s.inventoryViews(list, map[string]int64{host.Tenant + "|" + strings.ToLower(host.Host): id}),
		"history": history, "vulnerabilities": vulns, "status": s.firmwareStatus(r)})
}
