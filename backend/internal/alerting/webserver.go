// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package alerting

import (
	"context"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"ironwatch/internal/store"
)

// KindWebErrors: the share of web server responses with a server error (5xx) is above the threshold (percent),
// counted in the access logs of the web server modules and in the metrics of the reverse proxy modules over the
// last WebErrorsWindow.
const KindWebErrors = "web_errors"

const (
	// WebErrorsWindow is the time span the share is computed over.
	WebErrorsWindow = 10 * time.Minute
	// WebErrorsMinRequests: systems with fewer requests in the window are not judged (a single failed request
	// on a quiet server would otherwise be 100 %).
	WebErrorsMinRequests = 20
)

// WebAccessFilter matches the access log lines of the web server modules (LogsQL).
// Ironwatch's own requests for the status pages (every scrape) are left out.
const WebAccessFilter = `webserver:in("apache", "nginx") status:~"^[1-5][0-9][0-9]$" -path:in("/server-status", "/nginx_status", "/stub_status")`

// webErrorViolations reports every system whose share of 5xx responses is above the threshold: from the access
// logs of the web server modules (no subject) and from the metrics of the reverse proxy modules (subject: the
// module's instance).
func webErrorViolations(ctx context.Context, src Source, r store.Rule, hosts []store.HostRecord, now time.Time) ([]Violation, error) {
	samples, err := src.Query(ctx, proxyErrorsQuery())
	if err != nil {
		return nil, err
	}
	var out []Violation
	for _, s := range samples {
		pct := math.Round(10*s.Value) / 10
		if math.IsNaN(pct) || pct <= r.Threshold || s.Labels["host"] == "" {
			continue
		}
		out = append(out, Violation{Tenant: s.Labels["tenant"], Site: s.Labels["site"], Host: s.Labels["host"],
			Subject: s.Labels["instance"], Value: pct})
	}
	logs, err := webLogErrorViolations(ctx, src, r, hosts, now)
	if err != nil {
		return nil, err
	}
	out = append(out, logs...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Value > out[j].Value })
	return out, nil
}

// webLogErrorViolations judges the access logs of the web server modules.
func webLogErrorViolations(ctx context.Context, src Source, r store.Rule, hosts []store.HostRecord, now time.Time) ([]Violation, error) {
	ls, ok := src.(LogSource)
	if !ok {
		return nil, nil
	}
	rows, err := ls.Logs(ctx, WebAccessFilter+` | stats by (tenant, host) count() requests, count() if (status:~"^5") errors`,
		now.Add(-WebErrorsWindow), now, 1000)
	if err != nil {
		return nil, err
	}
	site := map[string]string{}
	for _, h := range hosts {
		site[h.Tenant+"|"+strings.ToLower(h.Host)] = h.Site
	}
	var out []Violation
	for _, row := range rows {
		requests, _ := strconv.Atoi(row["requests"])
		errors, _ := strconv.Atoi(row["errors"])
		if requests < WebErrorsMinRequests || row["host"] == "" {
			continue
		}
		pct := math.Round(1000*float64(errors)/float64(requests)) / 10
		if pct <= r.Threshold {
			continue
		}
		out = append(out, Violation{Tenant: row["tenant"], Site: site[row["tenant"]+"|"+strings.ToLower(row["host"])], Host: row["host"],
			Value: pct})
	}
	return out, nil
}
