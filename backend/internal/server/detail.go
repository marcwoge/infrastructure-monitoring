// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"errors"
	"math"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"ironwatch/internal/alerting"
	"ironwatch/internal/store"
	"ironwatch/internal/upstream"
)

const (
	netDevFilter = `device!~"lo|veth.*|docker.*|br-.*|cali.*|flannel.*|cni.*|virbr.*|tun.*"`
	winNicFilter = `nic!~".*isatap.*|.*Loopback.*|.*Teredo.*"`
	maxIfSeries  = 8
)

// chart is one diagram on the detail page; all series share the response's time axis.
type chart struct {
	ID     string        `json:"id"`
	Unit   string        `json:"unit"` // %, bps, s
	Series []chartSeries `json:"series"`
}

type chartSeries struct {
	Name   string     `json:"name"`
	Values []*float64 `json:"values"`
}

type chartDef struct {
	id, unit, query, label string
	// names for unlabeled queries that return one series each (e.g. in/out)
	names []string
	extra []string
}

type diskRow struct {
	Mount     string   `json:"mount"`
	SizeBytes *float64 `json:"sizeBytes"`
	FreeBytes *float64 `json:"freeBytes"`
	UsedPct   *float64 `json:"usedPct"`
	DaysLeft  *float64 `json:"daysLeft"`
}

type serviceRow struct {
	Name        string `json:"name"`
	DisplayName string `json:"displayName,omitempty"`
	State       string `json:"state"`
}

type databaseRow struct {
	Type     string `json:"type"`
	Instance string `json:"instance"`
	Up       bool   `json:"up"`
}

type interfaceRow struct {
	Name     string   `json:"name"`
	Alias    string   `json:"alias,omitempty"`
	Up       *bool    `json:"up"`
	InBps    *float64 `json:"inBps"`
	OutBps   *float64 `json:"outBps"`
	SpeedBps *float64 `json:"speedBps"`
}

func (s *Server) hostDetail(w http.ResponseWriter, r *http.Request) {
	if !s.dataAvailable(w) {
		return
	}
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	host, err := s.opt.Store.HostByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !requestScope(r).allows(host.Tenant)) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	ctx := r.Context()
	filter := labelFilter("tenant", host.Tenant, "host", host.Host)
	tr := parseRange(r, "24h")
	g := newGrid(tr, time.Now())
	win := g.window()
	network := host.OS == "network"

	var defs []chartDef
	if network {
		defs = []chartDef{
			{id: "traffic_in", unit: "bps", label: "ifName", query: `8 * max by (ifName) (rate(ifHCInOctets[` + win + `]))`},
			{id: "traffic_out", unit: "bps", label: "ifName", query: `8 * max by (ifName) (rate(ifHCOutOctets[` + win + `]))`},
			{id: "response", unit: "s", names: []string{"snmp"}, query: `max(scrape_duration_seconds{os="network"})`},
		}
	} else {
		defs = []chartDef{
			{id: "cpu", unit: "%", names: []string{"cpu"}, query: withWindow(alerting.CPUQuery, win)},
			{id: "memory", unit: "%", names: []string{"memory"}, query: alerting.MemoryQuery},
			{id: "disk", unit: "%", label: "mount", query: alerting.DiskQuery},
			{id: "network", unit: "bps", names: []string{"in", "out"},
				query: `8 * sum(rate(node_network_receive_bytes_total{` + netDevFilter + `}[` + win + `]) or rate(windows_net_bytes_received_total{` + winNicFilter + `}[` + win + `]))`,
				extra: []string{`8 * sum(rate(node_network_transmit_bytes_total{` + netDevFilter + `}[` + win + `]) or rate(windows_net_bytes_sent_total{` + winNicFilter + `}[` + win + `]))`}},
		}
		defs = append(defs, redisCharts(win)...)
	}

	charts, fns := s.chartJobs(ctx, defs, g, filter)
	var (
		mu    sync.Mutex
		facts = map[string]any{}
		inst  = map[string][]upstream.Sample{}
		web   bool
		// summary for the web server card of the overview (nil without web server)
		webSum *webSummary
	)
	if !network {
		fns = append(fns, func() {
			restrict := requestScope(r).logsFilter()
			if web = s.hasWebServer(ctx, restrict, host, filter, g.start, time.Now()); web {
				webSum = s.webSummary(ctx, restrict, host, filter, g.start, time.Now())
			}
		})
	}

	instant := map[string]string{
		"uptime":           `time() - max(node_boot_time_seconds or windows_system_boot_time_timestamp_seconds or windows_system_system_up_time)`,
		"cores":            `count(node_cpu_seconds_total{mode="idle"} or windows_cpu_time_total{mode="idle"})`,
		"memory":           `max(node_memory_MemTotal_bytes or windows_memory_physical_total_bytes or windows_cs_physical_memory_bytes)`,
		"load1":            `max(node_load1)`,
		"os_linux":         `node_os_info`,
		"uname":            `node_uname_info`,
		"os_windows":       `windows_os_info`,
		"disk_size":        `max by (mount) (label_replace(node_filesystem_size_bytes{` + fsFilter + `}, "mount", "$1", "mountpoint", "(.*)")) or max by (mount) (label_replace(windows_logical_disk_size_bytes{volume!~"HarddiskVolume.*"}, "mount", "$1", "volume", "(.*)"))`,
		"disk_free":        `max by (mount) (label_replace(node_filesystem_avail_bytes{` + fsFilter + `}, "mount", "$1", "mountpoint", "(.*)")) or max by (mount) (label_replace(windows_logical_disk_free_bytes{volume!~"HarddiskVolume.*"}, "mount", "$1", "volume", "(.*)"))`,
		"disk_used":        alerting.DiskQuery,
		"disk_eta":         diskForecastQuery,
		"svc_failed_linux": `node_systemd_unit_state{state="failed"} == 1`,
		"svc_active_linux": `count(node_systemd_unit_state{state="active"} == 1)`,
		"svc_total_linux":  `count(node_systemd_unit_state{state="active"})`,
		"svc_auto_win":     `windows_service_start_mode{start_mode="auto"} == 1`,
		"svc_running_win":  `windows_service_state{state="running"} == 1`,
		"svc_info_win":     `windows_service_info`,
		"databases":        `{__name__=~"mssql_up|mysql_up|pg_up|redis_up|mongodb_up"}`,
		"if_status":        `ifOperStatus`,
		"if_in":            `8 * rate(ifHCInOctets[5m])`,
		"if_out":           `8 * rate(ifHCOutOctets[5m])`,
		"if_speed":         `ifHighSpeed * 1000000`,
		"if_alias":         `ifAlias`,
		"sys_descr":        `sysDescr`,
		"sys_uptime":       `sysUpTime / 100`,
	}
	if !network {
		for name, q := range containerQueries {
			instant[name] = q
		}
		for name, q := range redisQueries {
			instant[name] = q
		}
	}
	for name, q := range instant {
		fns = append(fns, func() {
			res, err := s.opt.Data.QueryFiltered(ctx, q, filter)
			if err != nil {
				s.log.Warn("detail query failed", "query", name, "err", err)
				return
			}
			mu.Lock()
			inst[name] = res
			mu.Unlock()
		})
	}
	runAll(fns...)

	first := func(name string) (upstream.Sample, bool) {
		if len(inst[name]) == 0 {
			return upstream.Sample{}, false
		}
		return inst[name][0], true
	}
	for _, f := range []struct{ name, key string }{{"uptime", "uptimeSeconds"}, {"cores", "cpuCores"}, {"memory", "memoryBytes"}, {"load1", "load1"}, {"sys_uptime", "uptimeSeconds"}} {
		if smp, ok := first(f.name); ok {
			facts[f.key] = math.Round(smp.Value*100) / 100
		}
	}
	if smp, ok := first("os_linux"); ok {
		facts["os"] = smp.Labels["pretty_name"]
	}
	if smp, ok := first("uname"); ok {
		facts["kernel"] = smp.Labels["release"]
		facts["arch"] = smp.Labels["machine"]
	}
	if smp, ok := first("os_windows"); ok {
		facts["os"] = strings.TrimSpace(smp.Labels["product"] + " " + smp.Labels["display_version"])
		if v := smp.Labels["version"]; v != "" {
			facts["kernel"] = v
		}
	}
	if smp, ok := first("sys_descr"); ok {
		facts["os"] = smp.Labels["sysDescr"]
	}

	// volumes
	disks := map[string]*diskRow{}
	disk := func(m string) *diskRow {
		if disks[m] == nil {
			disks[m] = &diskRow{Mount: m}
		}
		return disks[m]
	}
	for name, set := range map[string]func(*diskRow, float64){
		"disk_size": func(d *diskRow, v float64) { d.SizeBytes = &v },
		"disk_free": func(d *diskRow, v float64) { d.FreeBytes = &v },
		"disk_used": func(d *diskRow, v float64) { v = round2(v); d.UsedPct = &v },
		"disk_eta":  func(d *diskRow, v float64) { v = round2(v / 86400); d.DaysLeft = &v },
	} {
		for _, smp := range inst[name] {
			set(disk(smp.Labels["mount"]), smp.Value)
		}
	}
	diskList := make([]diskRow, 0, len(disks))
	for _, d := range disks {
		diskList = append(diskList, *d)
	}
	sort.Slice(diskList, func(i, j int) bool { return diskList[i].Mount < diskList[j].Mount })

	// services: failed systemd units, or Windows services set to start automatically that are not running
	services := map[string]any{"supported": false}
	if len(inst["svc_total_linux"]) > 0 {
		failed := []serviceRow{}
		for _, smp := range inst["svc_failed_linux"] {
			failed = append(failed, serviceRow{Name: smp.Labels["name"], State: "failed"})
		}
		active, _ := first("svc_active_linux")
		total, _ := first("svc_total_linux")
		services = map[string]any{"supported": true, "total": int(total.Value), "running": int(active.Value), "problems": failed}
	} else if len(inst["svc_auto_win"]) > 0 {
		running := map[string]bool{}
		for _, smp := range inst["svc_running_win"] {
			running[smp.Labels["name"]] = true
		}
		display := map[string]string{}
		for _, smp := range inst["svc_info_win"] {
			display[smp.Labels["name"]] = smp.Labels["display_name"]
		}
		stopped := []serviceRow{}
		run := 0
		for _, smp := range inst["svc_auto_win"] {
			n := smp.Labels["name"]
			if running[n] {
				run++
				continue
			}
			stopped = append(stopped, serviceRow{Name: n, DisplayName: display[n], State: "stopped"})
		}
		services = map[string]any{"supported": true, "total": len(inst["svc_auto_win"]), "running": run, "problems": stopped}
	}
	if list, ok := services["problems"].([]serviceRow); ok {
		sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	}

	dbs := []databaseRow{}
	for _, smp := range inst["databases"] {
		dbs = append(dbs, databaseRow{Type: strings.TrimSuffix(smp.Labels["__name__"], "_up"), Instance: smp.Labels["instance"], Up: smp.Value >= 1})
	}
	sort.Slice(dbs, func(i, j int) bool { return dbs[i].Type+dbs[i].Instance < dbs[j].Type+dbs[j].Instance })

	ifaces := interfaces(inst)

	// keep the busiest interfaces in the traffic charts
	for i := range charts {
		if strings.HasPrefix(charts[i].ID, "traffic_") && len(charts[i].Series) > maxIfSeries {
			sort.Slice(charts[i].Series, func(a, b int) bool { return peak(charts[i].Series[a].Values) > peak(charts[i].Series[b].Values) })
			charts[i].Series = charts[i].Series[:maxIfSeries]
		}
		if charts[i].ID == "disk" {
			sort.Slice(charts[i].Series, func(a, b int) bool { return charts[i].Series[a].Name < charts[i].Series[b].Name })
		}
	}

	open, err := s.opt.Store.OpenAlerts(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	alerts := slices.DeleteFunc(open, func(a store.Alert) bool { return a.Tenant != host.Tenant || a.Host != host.Host })

	writeJSON(w, http.StatusOK, map[string]any{
		"host": hostView{HostRecord: host, Online: time.Since(host.LastSeen) <= upstream.OnlineThreshold,
			Maintenance: store.InMaintenance(s.activeMaintenance(r, time.Now()), host.Tenant, host.Site, host.Host, time.Now())},
		"range":      tr.name,
		"step":       int64(g.step.Seconds()),
		"times":      g.times(),
		"facts":      facts,
		"charts":     charts,
		"disks":      diskList,
		"services":   services,
		"databases":  dbs,
		"interfaces": ifaces,
		"containers": containers(inst),
		"redis":      redisInstances(inst),
		"webserver":  web,
		"webSummary": webSum,
		"alerts":     alerts,
		"extension":  s.hostExtension(ctx, host, g),
	})
}

func interfaces(inst map[string][]upstream.Sample) []interfaceRow {
	rows := map[string]*interfaceRow{}
	get := func(l map[string]string) *interfaceRow {
		name := l["ifName"]
		if name == "" {
			name = l["ifDescr"]
		}
		if name == "" {
			name = l["ifIndex"]
		}
		if rows[name] == nil {
			rows[name] = &interfaceRow{Name: name}
		}
		return rows[name]
	}
	for _, smp := range inst["if_status"] {
		up := smp.Value == 1
		get(smp.Labels).Up = &up
	}
	for name, set := range map[string]func(*interfaceRow, float64){
		"if_in":    func(r *interfaceRow, v float64) { r.InBps = &v },
		"if_out":   func(r *interfaceRow, v float64) { r.OutBps = &v },
		"if_speed": func(r *interfaceRow, v float64) { r.SpeedBps = &v },
	} {
		for _, smp := range inst[name] {
			v := math.Round(smp.Value)
			set(get(smp.Labels), v)
		}
	}
	for _, smp := range inst["if_alias"] {
		get(smp.Labels).Alias = smp.Labels["ifAlias"]
	}
	out := make([]interfaceRow, 0, len(rows))
	for _, r := range rows {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func peak(values []*float64) float64 {
	m := 0.0
	for _, v := range values {
		if v != nil && *v > m {
			m = *v
		}
	}
	return m
}

// ---------- checks and devices ----------

type checkStatus struct {
	store.Check
	Success      *bool      `json:"success"`
	DurationSec  *float64   `json:"durationSec"`
	HTTPStatus   *float64   `json:"httpStatus"`
	CertDays     *float64   `json:"certDays"`
	Availability *float64   `json:"availability"`
	Spark        []*float64 `json:"spark"`
}

type deviceStatus struct {
	ID           int64      `json:"id"`
	Tenant       string     `json:"tenant"`
	Name         string     `json:"name"`
	Address      string     `json:"address"`
	Site         string     `json:"site"`
	Enabled      bool       `json:"enabled"`
	HostID       *int64     `json:"hostId"`
	Up           *bool      `json:"up"`
	ResponseSec  *float64   `json:"responseSec"`
	InBps        *float64   `json:"inBps"`
	OutBps       *float64   `json:"outBps"`
	IfUp         *int       `json:"ifUp"`
	IfTotal      *int       `json:"ifTotal"`
	Availability *float64   `json:"availability"`
	Spark        []*float64 `json:"spark"`
}

func (s *Server) checksStatus(w http.ResponseWriter, r *http.Request) {
	if !s.dataAvailable(w) {
		return
	}
	ctx := r.Context()
	sc := requestScope(r)
	filter := scopeFilter(sc)
	tr := parseRange(r, "24h")
	g := newGrid(tr, time.Now())
	rng := tr.name

	checks, err := s.opt.Store.ListChecks(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	devices, err := s.opt.Store.ListDevices(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	hosts, err := s.opt.Store.ListHosts(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}

	instant := map[string]string{
		"success":   `min by (tenant, check) (probe_success{check!=""})`,
		"duration":  `max by (tenant, check) (probe_duration_seconds{check!=""})`,
		"http":      `max by (tenant, check) (probe_http_status_code{check!=""})`,
		"cert":      `min by (tenant, check) ((probe_ssl_earliest_cert_expiry{check!=""} - time()) / 86400)`,
		"avail":     `100 * avg by (tenant, check) (avg_over_time(probe_success{check!=""}[` + rng + `]))`,
		"dev_up":    `max by (tenant, host) (up{os="network"})`,
		"dev_resp":  `max by (tenant, host) (scrape_duration_seconds{os="network"})`,
		"dev_in":    `8 * sum by (tenant, host) (rate(ifHCInOctets[5m]))`,
		"dev_out":   `8 * sum by (tenant, host) (rate(ifHCOutOctets[5m]))`,
		"dev_ifup":  `count by (tenant, host) (ifOperStatus == 1)`,
		"dev_iftot": `count by (tenant, host) (ifOperStatus)`,
		"dev_avail": `100 * avg by (tenant, host) (avg_over_time(up{os="network"}[` + rng + `]))`,
	}
	ranged := map[string]string{
		"check_spark":  `max by (tenant, check) (probe_duration_seconds{check!=""})`,
		"device_spark": `8 * sum by (tenant, host) (rate(ifHCInOctets[` + g.window() + `]) + rate(ifHCOutOctets[` + g.window() + `]))`,
	}
	var mu sync.Mutex
	inst := map[string]map[string]float64{}
	spark := map[string]map[string][]*float64{}
	var fns []func()
	for name, q := range instant {
		fns = append(fns, func() {
			res, err := s.opt.Data.QueryFiltered(ctx, q, filter)
			if err != nil {
				s.log.Warn("checks query failed", "query", name, "err", err)
				return
			}
			m := map[string]float64{}
			for _, smp := range res {
				m[key(smp.Labels["tenant"], smp.Labels["check"]+smp.Labels["host"])] = smp.Value
			}
			mu.Lock()
			inst[name] = m
			mu.Unlock()
		})
	}
	for name, q := range ranged {
		fns = append(fns, func() {
			res, err := s.opt.Data.QueryRange(ctx, q, g.start, g.end(), g.step, filter)
			if err != nil {
				s.log.Warn("checks range query failed", "query", name, "err", err)
				return
			}
			m := map[string][]*float64{}
			for _, ser := range res {
				m[key(ser.Labels["tenant"], ser.Labels["check"]+ser.Labels["host"])] = g.align(ser)
			}
			mu.Lock()
			spark[name] = m
			mu.Unlock()
		})
	}
	runAll(fns...)

	val := func(name, k string) *float64 {
		if v, ok := inst[name][k]; ok {
			v = round2(v)
			return &v
		}
		return nil
	}
	intVal := func(name, k string) *int {
		if v, ok := inst[name][k]; ok {
			i := int(v)
			return &i
		}
		return nil
	}
	boolVal := func(name, k string) *bool {
		if v, ok := inst[name][k]; ok {
			b := v >= 1
			return &b
		}
		return nil
	}

	checkOut := []checkStatus{}
	for _, c := range checks {
		if !sc.allows(c.TenantSlug) {
			continue
		}
		k := key(c.TenantSlug, c.Name)
		checkOut = append(checkOut, checkStatus{
			Check: c, Success: boolVal("success", k), DurationSec: val("duration", k), HTTPStatus: val("http", k),
			CertDays: val("cert", k), Availability: val("avail", k), Spark: spark["check_spark"][k],
		})
	}

	hostIDs := map[string]int64{}
	for _, h := range hosts {
		hostIDs[key(h.Tenant, h.Host)] = h.ID
	}
	deviceOut := []deviceStatus{}
	for _, d := range devices {
		if !sc.allows(d.TenantSlug) {
			continue
		}
		k := key(d.TenantSlug, d.Name)
		ds := deviceStatus{
			ID: d.ID, Tenant: d.TenantSlug, Name: d.Name, Address: d.Address, Site: d.Site, Enabled: d.Enabled,
			Up: boolVal("dev_up", k), ResponseSec: val("dev_resp", k), InBps: val("dev_in", k), OutBps: val("dev_out", k),
			IfUp: intVal("dev_ifup", k), IfTotal: intVal("dev_iftot", k), Availability: val("dev_avail", k),
			Spark: spark["device_spark"][k],
		}
		if id, ok := hostIDs[k]; ok {
			ds.HostID = &id
		}
		deviceOut = append(deviceOut, ds)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"range":   tr.name,
		"step":    int64(g.step.Seconds()),
		"times":   g.times(),
		"checks":  checkOut,
		"devices": deviceOut,
	})
}
