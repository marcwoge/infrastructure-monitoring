// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package alerting

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"ironwatch/internal/store"
)

// Baseline rules: a value is unusual for this system at this time of day. The usual value ("baseline") is the
// larger of
//   - the median of the hour around the same time of day on each of the last 7 days, and
//   - the hour around the same time on the same weekday one week ago,
//
// so daily patterns (office hours, nightly backups) and weekly ones (a backup every Saturday) are both learned.
// A rule fires when the current value is at least the threshold times the baseline AND at least a fixed minimum
// above it (so a host idling at 1 % CPU does not alarm at 3 %). Systems with less than a week of history are not
// judged: the hour one week ago and at least 5 of the 7 daily hours must have data.
const (
	KindCPUUnusual          = "cpu_unusual"
	KindMemoryUnusual       = "memory_unusual"
	KindDiskIOUnusual       = "disk_io_unusual"
	KindNetworkUnusual      = "network_unusual"
	KindCheckLatencyUnusual = "check_latency_unusual"
)

const (
	// UnitFactor: the threshold of baseline rules is a multiple of the usual value.
	UnitFactor = "x"
	// baselineDays is how many past days at the same time of day form the baseline.
	baselineDays = 7
	// baselineMinDays: fewer days with data (e.g. a new system) are not judged.
	baselineMinDays = 5
	// baselineRefresh: the baseline moves slowly, so it is queried at most this often (the current value every cycle).
	baselineRefresh = 5 * time.Minute
)

// BaselineRule describes one baseline rule.
type BaselineRule struct {
	// Query is the current value per system (instant vector with tenant, site, host and, if set, Subject).
	Query string
	// Subject is the label used as alert subject ("" = the system itself).
	Subject string
	// Unit of the measured value: "%", "bit/s" or "s".
	Unit string
	// MinDelta is the least distance above the baseline, in Unit.
	MinDelta float64
}

// Measured values of the baseline rules.
const (
	// Disk busy time (percent of time with I/O in flight) of the busiest disk.
	DiskIOQuery = `100 * max by (tenant, site, host) (rate(node_disk_io_time_seconds_total{device!~"loop.*|ram.*|fd.*|sr.*|zram.*|nbd.*"}[5m]))
  or 100 * (1 - min by (tenant, site, host) (rate(windows_logical_disk_idle_seconds_total{volume!~"HarddiskVolume.*|_Total"}[5m])))`

	// Network traffic, both directions, in bit/s (virtual and loopback interfaces left out).
	NetworkQuery = `8 * sum by (tenant, site, host) (rate(node_network_receive_bytes_total{device!~"lo|veth.*|docker.*|br-.*|cali.*|flannel.*|cni.*|virbr.*|tun.*"}[5m])
    + rate(node_network_transmit_bytes_total{device!~"lo|veth.*|docker.*|br-.*|cali.*|flannel.*|cni.*|virbr.*|tun.*"}[5m]))
  or 8 * sum by (tenant, site, host) (rate(windows_net_bytes_total{nic!~".*isatap.*|.*Loopback.*|.*Teredo.*"}[5m]))`

	// Response time of successful checks (failed ones are reported by check_failed).
	CheckLatencyQuery = `max by (tenant, check) (probe_duration_seconds{check!=""} and probe_success{check!=""} == 1)`
)

var baselineRules = map[string]BaselineRule{
	KindCPUUnusual:          {Query: CPUQuery, Unit: "%", MinDelta: 20},
	KindMemoryUnusual:       {Query: MemoryQuery, Unit: "%", MinDelta: 15},
	KindDiskIOUnusual:       {Query: DiskIOQuery, Unit: "%", MinDelta: 25},
	KindNetworkUnusual:      {Query: NetworkQuery, Unit: "bit/s", MinDelta: 10e6},
	KindCheckLatencyUnusual: {Query: CheckLatencyQuery, Subject: "check", Unit: "s", MinDelta: 0.5},
}

// IsBaselineKind reports whether kind is a baseline rule.
func IsBaselineKind(kind string) bool { _, ok := baselineRules[kind]; return ok }

// BaselineRuleOf returns the baseline rule of kind.
func BaselineRuleOf(kind string) (BaselineRule, bool) { r, ok := baselineRules[kind]; return r, ok }

// BaselineQuery returns the history of query: the mean of the hour around the same time of day on each of the
// last baselineDays days, labelled ago="1" … ago="7" (ago="7" is the same weekday one week ago).
func BaselineQuery(query string) string {
	parts := make([]string, baselineDays)
	for d := 1; d <= baselineDays; d++ {
		// window [now - d days - 30 min, now - d days + 30 min]
		offset := time.Duration(d)*24*time.Hour - 30*time.Minute
		parts[d-1] = fmt.Sprintf(`label_set(avg_over_time((%s)[1h:5m] offset %s), "ago", "%d")`, query, promDuration(offset), d)
	}
	return strings.Join(parts, "\nor ")
}

// promDuration formats d as a PromQL duration in hours and minutes ("23h30m").
func promDuration(d time.Duration) string {
	h, m := int(d.Hours()), int(d.Minutes())%60
	if m == 0 {
		return strconv.Itoa(h) + "h"
	}
	return fmt.Sprintf("%dh%dm", h, m)
}

// Baseline combines the daily values of one system (index 1…7 = days ago; NaN = no data) into the usual value.
// ok is false when the history is too short.
func Baseline(days map[int]float64) (float64, bool) {
	week, ok := days[baselineDays]
	if !ok || math.IsNaN(week) {
		return 0, false
	}
	var vals []float64
	for d := 1; d <= baselineDays; d++ {
		if v, ok := days[d]; ok && !math.IsNaN(v) {
			vals = append(vals, v)
		}
	}
	if len(vals) < baselineMinDays {
		return 0, false
	}
	sort.Float64s(vals)
	median := vals[len(vals)/2]
	if len(vals)%2 == 0 {
		median = (vals[len(vals)/2-1] + vals[len(vals)/2]) / 2
	}
	return max(median, week), true
}

// Unusual reports whether value is unusual compared with baseline: at least factor times the baseline and at
// least minDelta above it.
func Unusual(value, baseline, factor, minDelta float64) bool {
	return value >= factor*baseline && value-baseline >= minDelta
}

// baselineCache keeps the baselines of each rule for baselineRefresh.
var baselineCache = struct {
	sync.Mutex
	m map[baselineKey]baselineEntry
}{m: map[baselineKey]baselineEntry{}}

type baselineKey struct {
	src   Source
	query string
}

type baselineEntry struct {
	at     time.Time
	values map[string]float64 // series key → baseline
}

// seriesKey identifies a system (and subject) across the current and the past values.
func seriesKey(labels map[string]string, subject string) string {
	return labels["tenant"] + "|" + labels["site"] + "|" + labels["host"] + "|" + labels[subject]
}

// baselines returns the usual values of query per series, from the cache while it is fresh.
func baselines(ctx context.Context, src Source, query, subject string, now time.Time) (map[string]float64, error) {
	key := baselineKey{src, query}
	baselineCache.Lock()
	e, ok := baselineCache.m[key]
	baselineCache.Unlock()
	if ok && now.Sub(e.at) < baselineRefresh && !now.Before(e.at) {
		return e.values, nil
	}
	samples, err := src.Query(ctx, BaselineQuery(query))
	if err != nil {
		return nil, err
	}
	days := map[string]map[int]float64{}
	for _, s := range samples {
		d, err := strconv.Atoi(s.Labels["ago"])
		if err != nil {
			continue
		}
		k := seriesKey(s.Labels, subject)
		if days[k] == nil {
			days[k] = map[int]float64{}
		}
		days[k][d] = s.Value
	}
	values := map[string]float64{}
	for k, d := range days {
		if b, ok := Baseline(d); ok {
			values[k] = b
		}
	}
	baselineCache.Lock()
	baselineCache.m[key] = baselineEntry{at: now, values: values}
	baselineCache.Unlock()
	return values, nil
}

// baselineViolations evaluates a baseline rule: the threshold is the factor over the usual value.
func baselineViolations(ctx context.Context, src Source, r store.Rule, now time.Time) ([]Violation, error) {
	br := baselineRules[r.Kind]
	current, err := src.Query(ctx, br.Query)
	if err != nil {
		return nil, err
	}
	if len(current) == 0 {
		return nil, nil
	}
	usual, err := baselines(ctx, src, br.Query, br.Subject, now)
	if err != nil {
		return nil, err
	}
	var out []Violation
	for _, s := range current {
		b, ok := usual[seriesKey(s.Labels, br.Subject)]
		if !ok || math.IsNaN(s.Value) || !Unusual(s.Value, b, r.Threshold, br.MinDelta) {
			continue
		}
		base := b
		out = append(out, Violation{Tenant: s.Labels["tenant"], Site: s.Labels["site"], Host: s.Labels["host"],
			Subject: s.Labels[br.Subject], Value: s.Value, Baseline: &base})
	}
	return out, nil
}
