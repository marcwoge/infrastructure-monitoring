// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"context"
	"errors"
	"math"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"ironwatch/internal/alerting"
	"ironwatch/internal/store"
	"ironwatch/internal/upstream"
)

// Status classes of web server responses (UI order).
var statusClasses = []string{"1xx", "2xx", "3xx", "4xx", "5xx"}

const webTopLimit = 10

type webServerRow struct {
	Type          string   `json:"type"` // apache | nginx | haproxy | traefik | caddy
	Instance      string   `json:"instance"`
	Up            bool     `json:"up"`
	UptimeSeconds *float64 `json:"uptimeSeconds"`
	Version       string   `json:"version,omitempty"`
	MPM           string   `json:"mpm,omitempty"`
}

// proxyTypes are the reverse proxy modules (values of their webserver label).
var proxyTypes = []string{"haproxy", "traefik", "caddy"}

// proxyBackendRow is a server behind a reverse proxy: an HAProxy server of a backend, a server of a Traefik service
// or a Caddy upstream (no backend).
type proxyBackendRow struct {
	Type     string `json:"type"`
	Instance string `json:"instance"`
	Backend  string `json:"backend,omitempty"`
	Server   string `json:"server"`
	State    string `json:"state"` // up | down; HAProxy also maint | drain | nolb
}

const proxyBackendLimit = 500

type topRow struct {
	Value string   `json:"value"`
	Hits  int64    `json:"hits"`
	Bytes *float64 `json:"bytes,omitempty"`
}

type webAccess struct {
	Times    []int64               `json:"times"`
	Step     int64                 `json:"step"`
	Requests map[string][]*float64 `json:"requests"` // per status class and bucket
	Bytes    []*float64            `json:"bytes"`    // sent per bucket
	Total    int64                 `json:"total"`
	Sent     float64               `json:"sentBytes"`
	Clients  int64                 `json:"clients"`
	Classes  map[string]int64      `json:"classes"`
	Statuses []topRow              `json:"statuses"`
	Top      map[string][]topRow   `json:"top"`
	Errors   map[string]string     `json:"errors,omitempty"` // parts whose query failed
	mu       sync.Mutex
}

// hostWeb returns the web server view of a system: status metrics of the web server modules (Apache's status page,
// nginx via exporter) and the access statistics from their access logs.
func (s *Server) hostWeb(w http.ResponseWriter, r *http.Request) {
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
	now := time.Now()
	g := newGrid(tr, now)
	win := g.window()

	defs := []chartDef{
		{id: "web_requests", unit: "rps", label: "instance",
			query: `sum by (instance) (rate(apache_accesses_total[` + win + `])) or sum by (instance) (rate(nginx_http_requests_total[` + win + `]))
  or ` + alerting.ProxyRequestRate(win)},
		{id: "web_proxy_errors", unit: "rps", label: "instance", query: alerting.ProxyErrorRate(win)},
		{id: "web_proxy_connections", unit: "count", label: "instance", query: alerting.ProxyConnections},
		{id: "web_workers", unit: "count", names: []string{"busy", "idle"},
			query: `sum(apache_workers{state="busy"})`, extra: []string{`sum(apache_workers{state="idle"})`}},
		{id: "web_connections", unit: "count", names: []string{"open", "waiting"},
			query: `sum(apache_connections{state="total"}) or sum(nginx_connections_active)`,
			extra: []string{`sum(apache_connections{state="keepalive"}) or sum(nginx_connections_waiting)`}},
		{id: "web_traffic", unit: "bps", names: []string{"out"}, query: `8 * 1024 * sum(rate(apache_sent_kilobytes_total[` + win + `]))`},
	}
	charts, fns := s.chartJobs(ctx, defs, g, filter)

	var servers []webServerRow
	var backends []proxyBackendRow
	fns = append(fns, func() { servers = s.webServers(ctx, filter) }, func() { backends = s.proxyBackends(ctx, filter) })

	start, end := g.start, now
	access := &webAccess{Top: map[string][]topRow{}, Classes: map[string]int64{}, Statuses: []topRow{}}
	fns = append(fns, s.accessJobs(ctx, access, webAccessQuery(requestScope(r).logsFilter(), host.Tenant, host.Host), start, end)...)
	runAll(fns...)

	writeJSON(w, http.StatusOK, map[string]any{
		"range":    tr.name,
		"step":     int64(g.step.Seconds()),
		"times":    g.times(),
		"servers":  servers,
		"backends": backends,
		"charts":   charts,
		"access":   access,
	})
}

// webServers reads state, uptime and version of the web servers of a system (status page metrics).
func (s *Server) webServers(ctx context.Context, filter string) []webServerRow {
	var fns []func()
	var (
		mu   sync.Mutex
		inst = map[string][]upstream.Sample{}
	)
	for name, q := range map[string]string{
		"apache_up":     `max by (instance) (apache_up)`,
		"nginx_up":      `max by (instance) (nginx_up)`,
		"apache_uptime": `max by (instance) (apache_uptime_seconds_total)`,
		"apache_info":   `apache_info`,
		// reverse proxies: the scrape of their metrics endpoint, start time (Traefik and Caddy: Go process metrics)
		// and HAProxy's version
		"proxy_up":      `max by (instance, webserver) (up{webserver=~"` + alerting.ProxyTypes + `"})`,
		"proxy_start":   `max by (instance, webserver) (haproxy_process_start_time_seconds or process_start_time_seconds{webserver=~"traefik|caddy"})`,
		"proxy_version": `max by (instance, version) (haproxy_process_build_info)`,
	} {
		fns = append(fns, func() {
			res, err := s.opt.Data.QueryFiltered(ctx, q, filter)
			if err != nil {
				s.log.Warn("web query failed", "query", name, "err", err)
				return
			}
			mu.Lock()
			inst[name] = res
			mu.Unlock()
		})
	}

	runAll(fns...)

	servers := []webServerRow{}
	uptime := map[string]float64{}
	for _, smp := range inst["apache_uptime"] {
		uptime[smp.Labels["instance"]] = smp.Value
	}
	info := map[string]map[string]string{}
	for _, smp := range inst["apache_info"] {
		info[smp.Labels["instance"]] = smp.Labels
	}
	for _, typ := range []string{"apache", "nginx"} {
		for _, smp := range inst[typ+"_up"] {
			row := webServerRow{Type: typ, Instance: smp.Labels["instance"], Up: smp.Value >= 1}
			if v, ok := uptime[row.Instance]; ok && typ == "apache" {
				v = math.Round(v)
				row.UptimeSeconds = &v
			}
			if l := info[row.Instance]; l != nil && typ == "apache" {
				row.Version, row.MPM = l["version"], l["mpm"]
			}
			servers = append(servers, row)
		}
	}
	start := map[string]float64{}
	for _, smp := range inst["proxy_start"] {
		start[smp.Labels["webserver"]+"|"+smp.Labels["instance"]] = smp.Value
	}
	version := map[string]string{}
	for _, smp := range inst["proxy_version"] {
		version[smp.Labels["instance"]] = smp.Labels["version"]
	}
	now := float64(time.Now().Unix())
	for _, smp := range inst["proxy_up"] {
		typ := smp.Labels["webserver"]
		if !slices.Contains(proxyTypes, typ) {
			continue
		}
		row := webServerRow{Type: typ, Instance: smp.Labels["instance"], Up: smp.Value >= 1}
		if v, ok := start[typ+"|"+row.Instance]; ok && v > 0 && v <= now {
			up := math.Round(now - v)
			row.UptimeSeconds = &up
		}
		if typ == "haproxy" {
			row.Version = version[row.Instance]
		}
		servers = append(servers, row)
	}
	sort.Slice(servers, func(i, j int) bool { return servers[i].Type+servers[i].Instance < servers[j].Type+servers[j].Instance })
	return servers
}

// proxyBackends lists the servers behind the reverse proxies of a system with their state (problems first).
func (s *Server) proxyBackends(ctx context.Context, filter string) []proxyBackendRow {
	out := []proxyBackendRow{}
	res, err := s.opt.Data.QueryFiltered(ctx, alerting.ProxyServers, filter)
	if err != nil {
		s.log.Warn("web query failed", "query", "proxy_servers", "err", err)
		return out
	}
	for _, smp := range res {
		l := smp.Labels
		row := proxyBackendRow{Type: l["webserver"], Instance: l["instance"], State: "down"}
		switch {
		case l["proxy"] != "" && l["state"] != "": // HAProxy: the series of the current state
			row.Type, row.Backend, row.Server, row.State = "haproxy", l["proxy"], l["server"], strings.ToLower(l["state"])
		case l["service"] != "": // Traefik
			row.Type, row.Backend, row.Server = "traefik", l["service"], l["url"]
		case l["upstream"] != "": // Caddy
			row.Type, row.Server = "caddy", l["upstream"]
		default:
			continue
		}
		if l["state"] == "" && smp.Value >= 1 {
			row.State = "up"
		}
		out = append(out, row)
	}
	rank := func(r proxyBackendRow) int {
		switch r.State {
		case "down":
			return 0
		case "up":
			return 2
		}
		return 1
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if rank(a) != rank(b) {
			return rank(a) < rank(b)
		}
		return a.Type+"\x00"+a.Instance+"\x00"+a.Backend+"\x00"+a.Server < b.Type+"\x00"+b.Instance+"\x00"+b.Backend+"\x00"+b.Server
	})
	if len(out) > proxyBackendLimit {
		out = out[:proxyBackendLimit]
	}
	return out
}

// webSummary is the web server card on the overview of a system: the state of its servers and the access log
// figures of the selected range.
type webSummary struct {
	Servers   []webServerRow `json:"servers"`
	Requests  int64          `json:"requests"`
	Clients   int64          `json:"clients"`
	Errors5xx int64          `json:"errors5xx"`
	Errors4xx int64          `json:"errors4xx"`
	Proxy     *proxySummary  `json:"proxy,omitempty"` // only for systems with a reverse proxy module
}

// proxySummary are the figures of a system's reverse proxies from their metrics: responses and server errors in
// the range, open connections and the servers behind them.
type proxySummary struct {
	Requests     int64    `json:"requests"`
	Errors5xx    int64    `json:"errors5xx"`
	Connections  *float64 `json:"connections"`
	Servers      int      `json:"servers"`
	ServersDown  int      `json:"serversDown"`
	BackendsDown []string `json:"backendsDown"` // backends without a usable server (HAProxy, Traefik)
}

func (s *Server) webSummary(ctx context.Context, restrict string, host store.HostRecord, filter string, start, end time.Time) *webSummary {
	out := &webSummary{}
	px := &proxySummary{BackendsDown: []string{}}
	var backends []proxyBackendRow
	win := strconv.FormatInt(max(int64(end.Sub(start).Seconds()), 60), 10) + "s"
	scalar := func(q string, dst func(float64)) func() {
		return func() {
			res, err := s.opt.Data.QueryFiltered(ctx, "sum("+q+")", filter)
			if err != nil {
				s.log.Warn("web summary query failed", "err", err)
				return
			}
			if len(res) == 1 && !math.IsNaN(res[0].Value) {
				dst(res[0].Value)
			}
		}
	}
	runAll(
		func() { out.Servers = s.webServers(ctx, filter) },
		func() { backends = s.proxyBackends(ctx, filter) },
		scalar(alerting.ProxyResponses(win, false), func(v float64) { px.Requests = int64(math.Round(v)) }),
		scalar(alerting.ProxyResponses(win, true), func(v float64) { px.Errors5xx = int64(math.Round(v)) }),
		scalar(alerting.ProxyConnections, func(v float64) { px.Connections = &v }),
		func() {
			rows, err := s.opt.Data.Logs(ctx, webAccessQuery(restrict, host.Tenant, host.Host)+
				` | stats count() requests, count() if (status:~"^5") e5, count() if (status:~"^4") e4, count_uniq(client_ip) clients`, start, end, 1)
			if err != nil || len(rows) != 1 {
				if err != nil {
					s.log.Warn("web summary query failed", "err", err)
				}
				return
			}
			n := func(k string) int64 { v, _ := strconv.ParseFloat(rows[0][k], 64); return int64(v) }
			out.Requests, out.Errors5xx, out.Errors4xx, out.Clients = n("requests"), n("e5"), n("e4"), n("clients")
		},
	)
	if !slices.ContainsFunc(out.Servers, func(r webServerRow) bool { return slices.Contains(proxyTypes, r.Type) }) {
		return out
	}
	usable := map[string]bool{} // backend → has a server that is up
	for _, b := range backends {
		px.Servers++
		if b.State == "down" {
			px.ServersDown++
		}
		if b.Backend != "" {
			k := b.Type + "\x00" + b.Instance + "\x00" + b.Backend
			usable[k] = usable[k] || b.State == "up"
		}
	}
	for k, ok := range usable {
		if !ok {
			px.BackendsDown = append(px.BackendsDown, k[strings.LastIndex(k, "\x00")+1:])
		}
	}
	slices.Sort(px.BackendsDown)
	px.BackendsDown = slices.Compact(px.BackendsDown)
	out.Proxy = px
	return out
}

// webAccessQuery selects the access log lines of one system (LogsQL), restricted to the user's tenants.
func webAccessQuery(restrict, tenant, host string) string {
	q := "tenant:=" + strconv.Quote(tenant) + " host:=" + strconv.Quote(host) + " " + alerting.WebAccessFilter
	if restrict != "" {
		q = restrict + " " + q
	}
	return q
}

// classOf returns the status class of an HTTP status ("" for anything else).
func classOf(status string) string {
	if len(status) != 3 || status[0] < '1' || status[0] > '5' {
		return ""
	}
	return status[:1] + "xx"
}

// accessJobs returns the queries that fill a (run them in parallel).
func (s *Server) accessJobs(ctx context.Context, a *webAccess, base string, start, end time.Time) []func() {
	hg := hitsGrid(start, end)
	a.Times, a.Step = hg.times(), int64(hg.step.Seconds())
	a.Requests = map[string][]*float64{}
	for _, c := range statusClasses {
		a.Requests[c] = hg.zeros()
	}
	a.Bytes = make([]*float64, hg.n)
	fail := func(part string, err error) {
		s.log.Warn("web access query failed", "part", part, "err", err)
		a.mu.Lock()
		if a.Errors == nil {
			a.Errors = map[string]string{}
		}
		msg := "query failed"
		var qe *upstream.QueryError
		if errors.As(err, &qe) {
			msg = qe.Message
		}
		a.Errors[part] = msg
		a.mu.Unlock()
	}
	logs := func(q string, limit int) ([]upstream.LogEntry, error) {
		return s.opt.Data.Logs(ctx, q, start, end, limit)
	}
	num := func(v string) float64 {
		f, _ := strconv.ParseFloat(v, 64)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return 0
		}
		return f
	}

	fns := []func(){
		func() { // requests over time per status class
			hits, err := s.opt.Data.LogHits(ctx, base, start, end, hg.step, "status")
			if err != nil {
				fail("requests", err)
				return
			}
			a.mu.Lock()
			defer a.mu.Unlock()
			for _, h := range hits {
				dst := a.Requests[classOf(h.Fields["status"])]
				if dst == nil {
					continue
				}
				for i, ts := range h.Timestamps {
					if k := hg.index(ts.Truncate(hg.step)); k >= 0 && k < hg.n {
						*dst[k] += float64(h.Values[i])
					}
				}
			}
		},
		func() { // bytes sent over time
			rows, err := logs(base+" | stats by (_time:"+strconv.FormatInt(int64(hg.step.Seconds()), 10)+"s) sum(bytes) bytes", hg.n+10)
			if err != nil {
				fail("bytes", err)
				return
			}
			a.mu.Lock()
			defer a.mu.Unlock()
			for _, row := range rows {
				ts, err := time.Parse(time.RFC3339Nano, row["_time"])
				if err != nil {
					continue
				}
				if k := hg.index(ts.Truncate(hg.step)); k >= 0 && k < hg.n {
					v := num(row["bytes"])
					if a.Bytes[k] != nil {
						v += *a.Bytes[k]
					}
					a.Bytes[k] = &v
				}
			}
		},
		func() { // totals
			rows, err := logs(base+" | stats count() requests, sum(bytes) bytes, count_uniq(client_ip) clients", 1)
			if err != nil {
				fail("totals", err)
				return
			}
			if len(rows) == 1 {
				a.mu.Lock()
				a.Total, a.Sent, a.Clients = int64(num(rows[0]["requests"])), num(rows[0]["bytes"]), int64(num(rows[0]["clients"]))
				a.mu.Unlock()
			}
		},
		func() { // status codes
			rows, err := logs(base+" | stats by (status) count() hits | sort by (hits desc) limit 100", 100)
			if err != nil {
				fail("statuses", err)
				return
			}
			a.mu.Lock()
			defer a.mu.Unlock()
			for _, row := range rows {
				n := int64(num(row["hits"]))
				if c := classOf(row["status"]); c != "" {
					a.Classes[c] += n
				}
				if len(a.Statuses) < webTopLimit {
					a.Statuses = append(a.Statuses, topRow{Value: row["status"], Hits: n})
				}
			}
		},
	}

	// top lists: name → extra filter and field
	tops := []struct{ name, filter, field string }{
		{"paths", "", "path"},
		{"notFound", ` status:="404"`, "path"},
		{"serverErrors", ` status:~"^5"`, "path"},
		{"clients", "", "client_ip"},
		{"referers", ` referer:* -referer:="-"`, "referer"},
		{"userAgents", ` user_agent:* -user_agent:="-"`, "user_agent"},
		{"vhosts", ` vhost:*`, "vhost"},
	}
	for _, tp := range tops {
		fns = append(fns, func() {
			rows, err := logs(base+tp.filter+" "+tp.field+":* | stats by ("+tp.field+") count() hits, sum(bytes) bytes | sort by (hits desc) limit "+strconv.Itoa(webTopLimit), webTopLimit)
			if err != nil {
				fail(tp.name, err)
				return
			}
			out := make([]topRow, 0, len(rows))
			for _, row := range rows {
				b := num(row["bytes"])
				out = append(out, topRow{Value: row[tp.field], Hits: int64(num(row["hits"])), Bytes: &b})
			}
			a.mu.Lock()
			a.Top[tp.name] = out
			a.mu.Unlock()
		})
	}
	return fns
}

// chartJobs returns the charts of defs and the queries that fill them (run them in parallel, then read charts).
func (s *Server) chartJobs(ctx context.Context, defs []chartDef, g grid, filter string) ([]chart, []func()) {
	var mu sync.Mutex
	charts := make([]chart, len(defs))
	var fns []func()
	for i, d := range defs {
		charts[i] = chart{ID: d.id, Unit: d.unit, Series: []chartSeries{}}
		queries := append([]string{d.query}, d.extra...)
		for qi, q := range queries {
			fns = append(fns, func() {
				res, err := s.opt.Data.QueryRange(ctx, q, g.start, g.end(), g.step, filter)
				if err != nil {
					s.log.Warn("range query failed", "chart", d.id, "err", err)
					return
				}
				var out []chartSeries
				for _, ser := range res {
					name := ser.Labels[d.label]
					if d.label == "" && qi < len(d.names) {
						name = d.names[qi]
					}
					out = append(out, chartSeries{Name: name, Values: g.align(ser)})
				}
				mu.Lock()
				charts[i].Series = append(charts[i].Series, out...)
				mu.Unlock()
			})
		}
	}
	return charts, fns
}

// hasWebServer reports whether a system has a web server module: status metrics or access log lines in the range.
func (s *Server) hasWebServer(ctx context.Context, restrict string, host store.HostRecord, filter string, start, end time.Time) bool {
	if res, err := s.opt.Data.QueryFiltered(ctx, `count({__name__=~"apache_up|nginx_up"} or up{webserver=~"`+alerting.ProxyTypes+`"})`, filter); err == nil && len(res) > 0 {
		return true
	}
	rows, err := s.opt.Data.Logs(ctx, webAccessQuery(restrict, host.Tenant, host.Host)+" | limit 1", start, end, 1)
	return err == nil && len(rows) > 0
}
