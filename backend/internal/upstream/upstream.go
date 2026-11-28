// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

// Package upstream talks to the engines Ironwatch orchestrates
// (VictoriaMetrics, VictoriaLogs, Wazuh) via their public HTTP APIs.
package upstream

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"ironwatch/internal/config"
)

type State string

const (
	StateUp       State = "up"
	StateDown     State = "down"
	StateDisabled State = "disabled"
)

// ComponentStatus is the health of one engine as shown on the dashboard.
type ComponentStatus struct {
	ID        string         `json:"id"`
	State     State          `json:"state"`
	LatencyMS int64          `json:"latencyMs"`
	Error     string         `json:"error,omitempty"`
	Details   map[string]any `json:"details,omitempty"`
}

// Host is a monitored system that has reported metrics.
type Host struct {
	Tenant   string    `json:"tenant"`
	Site     string    `json:"site"`
	Host     string    `json:"host"`
	OS       string    `json:"os"`
	LastSeen time.Time `json:"lastSeen"`
	Online   bool      `json:"online"`
}

// OnlineThreshold is how recent the last sample must be for a host to count as online.
// Agents push every 30 s, extensions poll every minute (plus timeout) and the registry
// is synced every 30 s – 3 minutes avoids flapping between online and offline.
const OnlineThreshold = 3 * time.Minute

type Client struct {
	cfg          config.Config
	http         *http.Client
	wazuh        *http.Client
	now          func() time.Time
	wazuhEnabled atomic.Bool
}

// stackCA reads the stack CA; nil (system roots) when it is missing or unreadable – the status check then
// reports the certificate error instead of the core failing to start.
func stackCA(file string) *x509.CertPool {
	if file == "" {
		return nil
	}
	pem, err := os.ReadFile(file)
	if err != nil || len(pem) == 0 {
		return nil
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil
	}
	return pool
}

func New(cfg config.Config) *Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	wazuhTransport := transport.Clone()
	// The manager API presents a certificate signed by the stack CA (init); verify against it like the
	// security client does. IRONWATCH_WAZUH_INSECURE_TLS stays as an opt-out for debugging.
	wazuhTLS := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: stackCA(cfg.Wazuh.IndexerCAFile)}
	if cfg.Wazuh.InsecureTLS {
		wazuhTLS.InsecureSkipVerify = true //nolint:gosec // opt-in for debugging certificate problems
	}
	wazuhTransport.TLSClientConfig = wazuhTLS
	c := &Client{
		cfg:   cfg,
		http:  &http.Client{Timeout: 5 * time.Second, Transport: AuthTransport(cfg, transport)},
		wazuh: &http.Client{Timeout: 5 * time.Second, Transport: wazuhTransport},
		now:   time.Now,
	}
	c.wazuhEnabled.Store(true)
	return c
}

// AuthTransport adds the basic auth credentials of VictoriaMetrics and VictoriaLogs to requests
// for their URLs (by scheme and host); other requests pass unchanged.
func AuthTransport(cfg config.Config, next http.RoundTripper) http.RoundTripper {
	creds := map[string]string{}
	for raw, pw := range map[string]string{cfg.VictoriaMetricsURL: cfg.VictoriaMetricsPassword, cfg.VictoriaLogsURL: cfg.VictoriaLogsPassword} {
		if u, err := url.Parse(raw); err == nil && pw != "" && u.Host != "" {
			creds[u.Scheme+"://"+u.Host] = pw
		}
	}
	if len(creds) == 0 {
		return next
	}
	return authTransport{next: next, creds: creds}
}

type authTransport struct {
	next  http.RoundTripper
	creds map[string]string
}

func (t authTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if pw, ok := t.creds[r.URL.Scheme+"://"+r.URL.Host]; ok && r.Header.Get("Authorization") == "" {
		r = r.Clone(r.Context())
		r.SetBasicAuth(config.UpstreamUser, pw)
	}
	return t.next.RoundTrip(r)
}

// BasicAuthHeader is the Authorization header value for user and password ("" if password is empty).
func BasicAuthHeader(user, password string) string {
	if password == "" {
		return ""
	}
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password))
}

// SetWazuhEnabled toggles the Wazuh integration (web setting).
func (c *Client) SetWazuhEnabled(on bool) { c.wazuhEnabled.Store(on) }

// WazuhEnabled reports whether the security module is configured and switched on.
func (c *Client) WazuhEnabled() bool { return c.wazuhActive() }

func (c *Client) wazuhActive() bool { return c.cfg.Wazuh.Configured() && c.wazuhEnabled.Load() }

// Status checks all engines concurrently.
func (c *Client) Status(ctx context.Context) []ComponentStatus {
	checks := []struct {
		id string
		fn func(context.Context) (map[string]any, error)
	}{
		{"victoriametrics", func(ctx context.Context) (map[string]any, error) {
			return nil, c.expectOK(ctx, c.cfg.VictoriaMetricsURL+"/health")
		}},
		{"victorialogs", func(ctx context.Context) (map[string]any, error) {
			return nil, c.expectOK(ctx, c.cfg.VictoriaLogsURL+"/health")
		}},
		{"wazuh", c.wazuhStatus},
	}

	out := make([]ComponentStatus, len(checks))
	var wg sync.WaitGroup
	for i, chk := range checks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if chk.id == "wazuh" && !c.wazuhActive() {
				out[i] = ComponentStatus{ID: chk.id, State: StateDisabled}
				return
			}
			start := c.now()
			details, err := chk.fn(ctx)
			st := ComponentStatus{ID: chk.id, State: StateUp, LatencyMS: c.now().Sub(start).Milliseconds(), Details: details}
			if err != nil {
				st.State = StateDown
				st.Error = err.Error()
			}
			out[i] = st
		}()
	}
	wg.Wait()
	return out
}

func (c *Client) expectOK(ctx context.Context, u string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer drain(resp)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	return nil
}

// HostsQuery returns the exact timestamp of the last raw sample per host within 24h
// (MetricsQL tlast_over_time; a subquery would round to its step and make hosts look stale).
// Agents attach site/host/os as external labels; the gateway enforces tenant (see deploy/agents).
//
// Extension devices are polled at their package's interval (up to an hour) and report
// ironwatch_extension_interval_seconds. Such a host counts as seen until its next poll is due
// (interval minus the minute agents report in), so a device polled every five minutes neither
// looks offline nor fires host_down between two polls. Hosts caps the result at now.
const HostsQuery = `max by (tenant, site, host, os) (
  tlast_over_time(up{host!=""}[24h])
    + on (tenant, site, host) group_left ()
      clamp_min(max by (tenant, site, host) (last_over_time(ironwatch_extension_interval_seconds{host!=""}[24h])) - 60, 0)
  or tlast_over_time(up{host!=""}[24h])
)`

// Sample is one series of an instant vector query result.
type Sample struct {
	Labels map[string]string
	Value  float64
}

// Query runs an instant PromQL/MetricsQL query against VictoriaMetrics.
func (c *Client) Query(ctx context.Context, query string) ([]Sample, error) {
	u := c.cfg.VictoriaMetricsURL + "/api/v1/query?" + url.Values{"query": {query}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer drain(resp)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("victoriametrics query: HTTP %d", resp.StatusCode)
	}

	var body struct {
		Status string `json:"status"`
		Data   struct {
			Result []struct {
				Metric map[string]string `json:"metric"`
				Value  [2]any            `json:"value"`
			} `json:"result"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, fmt.Errorf("victoriametrics query: decode: %w", err)
	}
	if body.Status != "success" {
		return nil, fmt.Errorf("victoriametrics query: status %q", body.Status)
	}
	out := make([]Sample, 0, len(body.Data.Result))
	for _, r := range body.Data.Result {
		s, ok := r.Value[1].(string)
		if !ok {
			continue
		}
		f, err := strconv.ParseFloat(s, 64)
		if err != nil {
			continue
		}
		out = append(out, Sample{Labels: r.Metric, Value: f})
	}
	return out, nil
}

// Hosts lists all systems that reported metrics during the last 24 hours.
func (c *Client) Hosts(ctx context.Context) ([]Host, error) {
	samples, err := c.Query(ctx, HostsQuery)
	if err != nil {
		return nil, err
	}
	now := c.now()
	hosts := make([]Host, 0, len(samples))
	for _, s := range samples {
		last := time.Unix(int64(s.Value), 0).UTC()
		if last.After(now) {
			last = now // seen until the next poll of an extension device (see HostsQuery)
		}
		hosts = append(hosts, Host{
			Tenant:   s.Labels["tenant"],
			Site:     s.Labels["site"],
			Host:     s.Labels["host"],
			OS:       s.Labels["os"],
			LastSeen: last,
			Online:   now.Sub(last) <= OnlineThreshold,
		})
	}
	sort.Slice(hosts, func(i, j int) bool {
		a, b := hosts[i], hosts[j]
		if a.Tenant != b.Tenant {
			return a.Tenant < b.Tenant
		}
		if a.Site != b.Site {
			return a.Site < b.Site
		}
		return a.Host < b.Host
	})
	return hosts, nil
}

// wazuhStatus authenticates against the Wazuh API and returns the agent summary.
func (c *Client) wazuhStatus(ctx context.Context) (map[string]any, error) {
	w := c.cfg.Wazuh
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.APIURL+"/security/user/authenticate", nil)
	if err != nil {
		return nil, err
	}
	req.SetBasicAuth(w.User, w.Password)
	resp, err := c.wazuh.Do(req)
	if err != nil {
		return nil, err
	}
	var auth struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	err = decodeJSON(resp, &auth)
	if err != nil {
		return nil, fmt.Errorf("authenticate: %w", err)
	}
	if auth.Data.Token == "" {
		return nil, fmt.Errorf("authenticate: empty token")
	}

	req, err = http.NewRequestWithContext(ctx, http.MethodGet, w.APIURL+"/agents/summary/status", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+auth.Data.Token)
	resp, err = c.wazuh.Do(req)
	if err != nil {
		return nil, err
	}
	var summary struct {
		Data struct {
			Connection map[string]int `json:"connection"`
		} `json:"data"`
	}
	if err := decodeJSON(resp, &summary); err != nil {
		return nil, fmt.Errorf("agents summary: %w", err)
	}
	details := map[string]any{}
	for k, v := range summary.Data.Connection {
		details["agents_"+k] = v
	}
	return details, nil
}

func decodeJSON(resp *http.Response, v any) error {
	defer drain(resp)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(v)
}

func drain(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
}
