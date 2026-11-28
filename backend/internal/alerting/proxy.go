// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package alerting

import (
	"fmt"
	"strconv"
)

// Reverse proxies (agent modules "haproxy", "traefik" and "caddy") are read from the metrics they expose themselves:
// HAProxy's built-in exporter (2.4 or newer: states as a "state" label), Traefik's Prometheus metrics (v2 and v3) and
// Caddy's metrics (global option "metrics"). Their series carry the label webserver=haproxy|traefik|caddy and the
// module's instance.

// KindProxyBackendDown: a load-balanced backend has no usable server left (HAProxy backend DOWN, Traefik service
// with no healthy server).
const KindProxyBackendDown = "proxy_backend_down"

// KindProxyServerDown: one server behind a reverse proxy fails its health check (HAProxy server DOWN, Traefik
// server down, Caddy upstream unhealthy). Servers of a backend that is down as a whole are left to
// KindProxyBackendDown; servers in maintenance (MAINT) are not reported.
const KindProxyServerDown = "proxy_server_down"

// ProxyTypes are the values of the webserver label of the reverse proxy modules.
const ProxyTypes = "haproxy|traefik|caddy"

const (
	proxyBackendQuery = `min by (tenant, site, host, instance, backend) (
    label_replace(haproxy_backend_status{state="UP"}, "backend", "$1", "proxy", "(.+)")
  or label_replace(max by (tenant, site, host, instance, service) (traefik_service_server_up), "backend", "$1", "service", "(.+)"))`

	proxyServerQuery = `min by (tenant, site, host, instance, server) (
    (label_join(1 - haproxy_server_status{state="DOWN"}, "server", "/", "proxy", "server")
      unless on (tenant, host, instance, proxy) (haproxy_backend_status{state="UP"} == 0))
  or (label_join(traefik_service_server_up, "server", " ", "service", "url")
      unless on (tenant, host, instance, service) (max by (tenant, host, instance, service) (traefik_service_server_up) == 0))
  or label_replace(caddy_reverse_proxy_upstreams_healthy, "server", "$1", "upstream", "(.+)"))`
)

// proxyResponses sums fn(counter[window]) of the HTTP responses of all reverse proxies by the labels in by;
// errorsOnly keeps server errors (5xx). HAProxy counts per frontend and status class, Traefik per entry point and
// status code. Caddy counts every request once per handler it passes (e.g. subroute and reverse_proxy): per server
// the handler with the most requests stands for the server.
func proxyResponses(fn, window, by string, errorsOnly bool) string {
	ha, code := "", ""
	if errorsOnly {
		ha, code = `{code="5xx"}`, `{code=~"5.."}`
	}
	return fmt.Sprintf(`sum by (%[3]s) (%[1]s(haproxy_frontend_http_responses_total%[4]s[%[2]s]))
  or sum by (%[3]s) (%[1]s(traefik_entrypoint_requests_total%[5]s[%[2]s]))
  or sum by (%[3]s) (max by (%[3]s, server) (sum by (%[3]s, server, handler) (%[1]s(caddy_http_request_duration_seconds_count%[5]s[%[2]s]))))`,
		fn, window, by, ha, code)
}

// ProxyRequestRate is the query for the requests per second of each reverse proxy instance (window e.g. "5m").
func ProxyRequestRate(window string) string {
	return fmt.Sprintf(`sum by (instance) (rate(haproxy_frontend_http_requests_total[%[1]s]))
  or sum by (instance) (rate(traefik_entrypoint_requests_total[%[1]s]))
  or sum by (instance) (max by (instance, server) (sum by (instance, server, handler) (rate(caddy_http_requests_total[%[1]s]))))`, window)
}

// ProxyErrorRate is the query for the server errors (5xx) per second of each reverse proxy instance.
func ProxyErrorRate(window string) string { return proxyResponses("rate", window, "instance", true) }

// ProxyResponses is the query for the responses (all, or server errors only) of each reverse proxy instance
// within window.
func ProxyResponses(window string, errorsOnly bool) string {
	return proxyResponses("increase", window, "instance", errorsOnly)
}

// ProxyConnections is the query for the open connections of each reverse proxy instance: HAProxy's current
// sessions of its frontends, Traefik's open connections (v3; v2: per entry point), Caddy's requests in flight.
const ProxyConnections = `sum by (instance) (haproxy_frontend_current_sessions)
  or sum by (instance) (traefik_open_connections or traefik_entrypoint_open_connections)
  or sum by (instance) (max by (instance, server) (caddy_http_requests_in_flight))`

// ProxyServers lists the servers behind the reverse proxies with their state: HAProxy's servers (one series per
// current state), Traefik's servers and Caddy's upstreams (1 healthy, 0 not).
const ProxyServers = `haproxy_server_status == 1 or traefik_service_server_up or caddy_reverse_proxy_upstreams_healthy`

// proxyErrorsQuery returns the share of server errors (percent) per reverse proxy instance over WebErrorsWindow,
// for instances with at least WebErrorsMinRequests responses.
func proxyErrorsQuery() string {
	by := "tenant, site, host, instance"
	w := strconv.Itoa(int(WebErrorsWindow.Minutes())) + "m"
	all := proxyResponses("increase", w, by, false)
	return fmt.Sprintf("100 * (%s)\n  / (%s)\n  and ((%s) >= %d)", proxyResponses("increase", w, by, true), all, all, WebErrorsMinRequests)
}
