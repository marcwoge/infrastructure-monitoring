// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"net/http"
	"sort"
	"sync"
	"time"

	"ironwatch/internal/alerting"
	"ironwatch/internal/upstream"
)

const (
	// filesystems that never fill up in a meaningful way
	fsFilter = `fstype!~"tmpfs|devtmpfs|overlay|squashfs|ramfs|iso9660|nsfs|proc|sysfs|cgroup2?|autofs|fuse\\..*",mountpoint!~"/etc/.+"` // files bind-mounted into containers are no disks

	// seconds until a volume is full at the growth rate of the last 6 hours (only growing volumes
	// with at least one hour of samples – a trend from a few minutes is meaningless)
	diskForecastQuery = `max by (tenant, site, host, mount) (label_replace(
    (node_filesystem_avail_bytes{` + fsFilter + `} / -deriv(node_filesystem_avail_bytes{` + fsFilter + `}[6h]) > 0)
      and (count_over_time(node_filesystem_avail_bytes{` + fsFilter + `}[6h]) >= 120),
    "mount", "$1", "mountpoint", "(.*)"))
  or max by (tenant, site, host, mount) (label_replace(
    (windows_logical_disk_free_bytes{volume!~"HarddiskVolume.*"} / -deriv(windows_logical_disk_free_bytes{volume!~"HarddiskVolume.*"}[6h]) > 0)
      and (count_over_time(windows_logical_disk_free_bytes{volume!~"HarddiskVolume.*"}[6h]) >= 120),
    "mount", "$1", "volume", "(.*)"))`

	forecastDays = 30
	topN         = 5
)

type hostUsage struct {
	Tenant string   `json:"tenant"`
	Site   string   `json:"site"`
	Host   string   `json:"host"`
	CPU    *float64 `json:"cpu"`
	Memory *float64 `json:"memory"`
	Disk   *float64 `json:"disk"`
}

type topEntry struct {
	Tenant string  `json:"tenant"`
	Host   string  `json:"host"`
	Mount  string  `json:"mount,omitempty"`
	Value  float64 `json:"value"`
}

type diskForecast struct {
	Tenant   string   `json:"tenant"`
	Host     string   `json:"host"`
	Mount    string   `json:"mount"`
	UsedPct  *float64 `json:"usedPct"`
	DaysLeft float64  `json:"daysLeft"`
}

type overviewCounts struct {
	Systems       int            `json:"systems"`
	SystemsOnline int            `json:"systemsOnline"`
	Devices       int            `json:"devices"`
	DevicesUp     int            `json:"devicesUp"`
	Checks        int            `json:"checks"`
	ChecksOK      int            `json:"checksOk"`
	Alerts        map[string]int `json:"alerts"` // open firing alerts by severity
	LogErrors     int64          `json:"logErrors"`
	LogWarnings   int64          `json:"logWarnings"`
	AlertsFired   int            `json:"alertsFired"`
}

// overview aggregates everything the start page shows. Engine failures leave
// the affected parts empty instead of failing the whole page.
func (s *Server) overview(w http.ResponseWriter, r *http.Request) {
	if !s.dataAvailable(w) {
		return
	}
	ctx := r.Context()
	sc := requestScope(r)
	filter := scopeFilter(sc)
	tr := parseRange(r, "24h")
	g := newGrid(tr, time.Now())
	win := g.window()

	hosts, err := s.opt.Store.ListHosts(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	hosts = filterHosts(sc, hosts)
	open, err := s.opt.Store.OpenAlerts(ctx)
	if err != nil {
		s.internalError(w, err)
		return
	}
	var tenants []string
	if !sc.all {
		tenants = sc.list()
	}
	history, err := s.opt.Store.AlertHistory(ctx, g.start, g.step, tenants)
	if err != nil {
		s.internalError(w, err)
		return
	}

	counts := overviewCounts{Alerts: map[string]int{"critical": 0, "warning": 0, "info": 0}}
	now := time.Now()
	for _, h := range hosts {
		if h.OS == "network" {
			counts.Devices++
			continue
		}
		counts.Systems++
		if now.Sub(h.LastSeen) <= upstream.OnlineThreshold {
			counts.SystemsOnline++
		}
	}
	for _, a := range filterAlerts(sc, open) {
		if a.Status == "firing" {
			counts.Alerts[a.Severity]++
		}
	}

	series := map[string][]*float64{}
	alertSeries := map[string][]*float64{"critical": g.zeros(), "warning": g.zeros(), "info": g.zeros()}
	for _, b := range history {
		if ser, ok := alertSeries[b.Severity]; ok {
			if k := g.index(b.Bucket); k >= 0 && k < g.n {
				*ser[k] += float64(b.Count)
				counts.AlertsFired += b.Count
			}
		}
	}
	for sev, v := range alertSeries {
		series["alerts_"+sev] = v
	}

	// engine queries run concurrently; each fills its own variables
	var (
		mu                        sync.Mutex
		wg                        sync.WaitGroup
		cpuNow, memNow, diskNow   []upstream.Sample
		forecastNow               []upstream.Sample
		devicesUp, probes         []upstream.Sample
		logErrs, logWarns         []*float64
		logErrTotal, logWarnTotal int64
	)
	instant := func(dst *[]upstream.Sample, q string) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := s.opt.Data.QueryFiltered(ctx, q, filter)
			if err != nil {
				s.log.Warn("overview query failed", "err", err)
				return
			}
			*dst = res
		}()
	}
	rangeQ := func(name, q string) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := s.opt.Data.QueryRange(ctx, q, g.start, g.end(), g.step, filter)
			if err != nil {
				s.log.Warn("overview range query failed", "err", err)
				return
			}
			var v []*float64
			if len(res) > 0 {
				v = g.align(res[0])
			}
			mu.Lock()
			series[name] = v
			mu.Unlock()
		}()
	}

	instant(&cpuNow, alerting.CPUQuery)
	instant(&memNow, alerting.MemoryQuery)
	instant(&diskNow, alerting.DiskQuery)
	instant(&forecastNow, diskForecastQuery)
	instant(&devicesUp, `max by (tenant, host) (up{os="network"})`)
	instant(&probes, `min by (tenant, check) (probe_success{check!=""})`)
	cpu, mem := withWindow(alerting.CPUQuery, win), withWindow(alerting.MemoryQuery, win)
	rangeQ("cpu_median", "quantile(0.5, "+cpu+")")
	rangeQ("cpu_max", "max("+cpu+")")
	rangeQ("memory_median", "quantile(0.5, "+mem+")")
	rangeQ("memory_max", "max("+mem+")")
	rangeQ("disk_max", "max("+alerting.DiskQuery+")")

	wg.Add(1)
	go func() {
		defer wg.Done()
		hits, err := s.opt.Data.LogHits(ctx, logsQuery(sc, logFilter{Levels: []string{"error", "warning"}}), g.start, g.end().Add(g.step), g.step, "level")
		if err != nil {
			s.log.Warn("overview log hits failed", "err", err)
			return
		}
		logErrs, logWarns = g.zeros(), g.zeros()
		for _, h := range hits {
			dst, total := logWarns, &logWarnTotal
			if levelClass(h.Fields["level"]) == "error" {
				dst, total = logErrs, &logErrTotal
			}
			for i, ts := range h.Timestamps {
				if k := g.index(ts); k >= 0 && k < g.n {
					*dst[k] += float64(h.Values[i])
				}
				*total += h.Values[i]
			}
		}
	}()
	wg.Wait()
	series["log_errors"], series["log_warnings"] = logErrs, logWarns
	counts.LogErrors, counts.LogWarnings = logErrTotal, logWarnTotal

	for _, d := range devicesUp {
		if d.Value >= 1 {
			counts.DevicesUp++
		}
	}
	counts.Checks = len(probes)
	for _, p := range probes {
		if p.Value >= 1 {
			counts.ChecksOK++
		}
	}

	// per-host usage for the host table bars and the top lists
	usage := map[string]*hostUsage{}
	get := func(l map[string]string) *hostUsage {
		k := key(l["tenant"], l["host"])
		if usage[k] == nil {
			usage[k] = &hostUsage{Tenant: l["tenant"], Site: l["site"], Host: l["host"]}
		}
		return usage[k]
	}
	values := func(samples []upstream.Sample, set func(*hostUsage, float64)) []float64 {
		out := make([]float64, 0, len(samples))
		for _, smp := range samples {
			v := round2(smp.Value)
			set(get(smp.Labels), v)
			out = append(out, v)
		}
		return out
	}
	cpuVals := values(cpuNow, func(u *hostUsage, v float64) { u.CPU = &v })
	memVals := values(memNow, func(u *hostUsage, v float64) { u.Memory = &v })
	diskUsed := map[string]float64{}
	for _, smp := range diskNow {
		v := round2(smp.Value)
		u := get(smp.Labels)
		if u.Disk == nil || v > *u.Disk {
			u.Disk = &v
		}
		diskUsed[key(smp.Labels["tenant"], smp.Labels["host"], smp.Labels["mount"])] = v
	}
	diskVals := []float64{}
	for _, u := range usage {
		if u.Disk != nil {
			diskVals = append(diskVals, *u.Disk)
		}
	}

	forecast := []diskForecast{}
	for _, smp := range forecastNow {
		days := smp.Value / 86400
		if days > forecastDays {
			continue
		}
		l := smp.Labels
		f := diskForecast{Tenant: l["tenant"], Host: l["host"], Mount: l["mount"], DaysLeft: round2(days)}
		if v, ok := diskUsed[key(l["tenant"], l["host"], l["mount"])]; ok {
			f.UsedPct = &v
		}
		forecast = append(forecast, f)
	}
	sort.Slice(forecast, func(i, j int) bool { return forecast[i].DaysLeft < forecast[j].DaysLeft })

	usageList := make([]hostUsage, 0, len(usage))
	for _, u := range usage {
		usageList = append(usageList, *u)
	}
	sort.Slice(usageList, func(i, j int) bool {
		return key(usageList[i].Tenant, usageList[i].Host) < key(usageList[j].Tenant, usageList[j].Host)
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"range":  tr.name,
		"step":   int64(g.step.Seconds()),
		"times":  g.times(),
		"counts": counts,
		"now": map[string]stats{
			"cpu":    summarize(cpuVals),
			"memory": summarize(memVals),
			"disk":   summarize(diskVals),
		},
		"series": series,
		"top": map[string][]topEntry{
			"cpu":    top(cpuNow, ""),
			"memory": top(memNow, ""),
			"disk":   top(diskNow, "mount"),
		},
		"forecast": forecast,
		"usage":    usageList,
	})
}

func top(samples []upstream.Sample, subject string) []topEntry {
	sorted := append([]upstream.Sample(nil), samples...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Value > sorted[j].Value })
	out := []topEntry{}
	for i := 0; i < len(sorted) && i < topN; i++ {
		l := sorted[i].Labels
		e := topEntry{Tenant: l["tenant"], Host: l["host"], Value: round2(sorted[i].Value)}
		if subject != "" {
			e.Mount = l[subject]
		}
		out = append(out, e)
	}
	return out
}

// runAll runs fns concurrently and waits for all of them.
func runAll(fns ...func()) {
	var wg sync.WaitGroup
	for _, fn := range fns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fn()
		}()
	}
	wg.Wait()
}
