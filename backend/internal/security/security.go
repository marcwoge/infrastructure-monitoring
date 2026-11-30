// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

// Package security reads the findings of the Wazuh security module: security events and vulnerabilities from
// the Wazuh indexer (OpenSearch) and the agent list from the Wazuh API. Apart from creating the agent group of
// each tenant (EnsureGroups) it only reads.
//
// Findings are selected by Wazuh agent ID, never by host name: names are chosen by whoever enrolls an agent and
// can repeat across tenants. Binding (tenants.go) ties agent IDs to tenants.
package security

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Config describes how to reach Wazuh.
type Config struct {
	IndexerURL      string // e.g. https://wazuh.indexer:9200 ("" = security module not available)
	IndexerUser     string
	IndexerPassword string
	IndexerCAFile   string // PEM of the stack CA; empty = system roots
	APIURL          string
	APIUser         string
	APIPassword     string
	APIInsecureTLS  bool
}

// Client queries the Wazuh indexer and API.
type Client struct {
	cfg     Config
	indexer *http.Client
	api     *http.Client
	now     func() time.Time
}

// New builds a client; the CA file is read once. The same stack CA verifies the indexer and the manager API
// (both run inside the stack network with certificates signed by it). TLS verification for the API can be
// switched off with APIInsecureTLS (IRONWATCH_WAZUH_INSECURE_TLS) for debugging.
func New(cfg Config) (*Client, error) {
	pool, err := caPool(cfg.IndexerCAFile)
	if err != nil {
		return nil, err
	}
	indexerTLS := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}
	apiTLS := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, InsecureSkipVerify: cfg.APIInsecureTLS} //nolint:gosec // opt-in debugging escape hatch; default verifies against the stack CA
	return &Client{
		cfg:     cfg,
		indexer: &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{TLSClientConfig: indexerTLS}},
		api:     &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: apiTLS}},
		now:     time.Now,
	}, nil
}

// caPool reads the stack CA; a missing or empty file means "use the system roots" (nil pool).
func caPool(caFile string) (*x509.CertPool, error) {
	if caFile == "" {
		return nil, nil
	}
	pem, err := os.ReadFile(caFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read stack CA: %w", err)
	}
	if len(pem) == 0 {
		return nil, nil
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("stack CA %s: no certificate", caFile)
	}
	return pool, nil
}

// Available reports whether the indexer is configured (the security module may still be switched off).
func (c *Client) Available() bool {
	return c != nil && c.cfg.IndexerURL != "" && c.cfg.IndexerPassword != ""
}

// ---------- security events (wazuh-alerts-*) ----------

// Level buckets as documented by Wazuh: 0–6 low, 7–11 medium, 12–14 high, 15 critical.
const (
	LevelLow      = "low"
	LevelMedium   = "medium"
	LevelHigh     = "high"
	LevelCritical = "critical"
)

// Bucket returns the severity bucket of a Wazuh rule level.
func Bucket(level int) string {
	switch {
	case level >= 15:
		return LevelCritical
	case level >= 12:
		return LevelHigh
	case level >= 7:
		return LevelMedium
	}
	return LevelLow
}

// Event is one security event (a Wazuh alert).
type Event struct {
	Time        time.Time `json:"time"`
	AgentID     string    `json:"agentId"`
	Agent       string    `json:"agent"`
	Level       int       `json:"level"`
	Severity    string    `json:"severity"`
	RuleID      string    `json:"ruleId"`
	Description string    `json:"description"`
	Groups      []string  `json:"groups,omitempty"`
	Mitre       []string  `json:"mitre,omitempty"` // technique IDs, e.g. T1110
	Tactics     []string  `json:"tactics,omitempty"`
	Location    string    `json:"location,omitempty"`
	FullLog     string    `json:"fullLog,omitempty"`
}

// EventQuery selects events. AgentIDs nil = all agents; an empty, non-nil slice matches nothing.
type EventQuery struct {
	AgentIDs []string
	MinLevel int
	From, To time.Time
	Limit    int
	Text     string // optional free text (rule description or log)
}

func (q EventQuery) filter() []any {
	f := []any{
		map[string]any{"range": map[string]any{"timestamp": map[string]any{"gte": q.From.UTC().Format(time.RFC3339), "lte": q.To.UTC().Format(time.RFC3339)}}},
	}
	if q.MinLevel > 0 {
		f = append(f, map[string]any{"range": map[string]any{"rule.level": map[string]any{"gte": q.MinLevel}}})
	}
	if q.AgentIDs != nil {
		f = append(f, map[string]any{"terms": map[string]any{"agent.id": q.AgentIDs}})
	}
	if t := strings.TrimSpace(q.Text); t != "" {
		f = append(f, map[string]any{"simple_query_string": map[string]any{
			"query": t, "fields": []string{"rule.description", "full_log", "agent.name", "rule.id"}, "default_operator": "and",
		}})
	}
	return f
}

// vulnGroup marks Wazuh's alerts about vulnerable packages. They are not events on the system but its scan
// results, shown with more detail under vulnerabilities; as events they would flood the list (one per CVE and
// package) and raise security event alarms for every new CVE.
const vulnGroup = "vulnerability-detector"

func (q EventQuery) query() map[string]any {
	return map[string]any{"bool": map[string]any{
		"filter":   q.filter(),
		"must_not": []any{map[string]any{"term": map[string]any{"rule.groups": vulnGroup}}},
	}}
}

type alertDoc struct {
	Timestamp string `json:"timestamp"`
	Agent     struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"agent"`
	Rule struct {
		Level       int      `json:"level"`
		ID          string   `json:"id"`
		Description string   `json:"description"`
		Groups      []string `json:"groups"`
		Mitre       struct {
			ID     []string `json:"id"`
			Tactic []string `json:"tactic"`
		} `json:"mitre"`
	} `json:"rule"`
	Location string `json:"location"`
	FullLog  string `json:"full_log"`
}

// Events returns the newest matching events and the total count.
func (c *Client) Events(ctx context.Context, q EventQuery) ([]Event, int, error) {
	if q.AgentIDs != nil && len(q.AgentIDs) == 0 {
		return []Event{}, 0, nil
	}
	if q.Limit <= 0 || q.Limit > 500 {
		q.Limit = 100
	}
	body := map[string]any{
		"size":             q.Limit,
		"track_total_hits": true,
		"sort":             []any{map[string]any{"timestamp": "desc"}},
		"query":            q.query(),
		"_source":          []string{"timestamp", "agent.id", "agent.name", "rule.level", "rule.id", "rule.description", "rule.groups", "rule.mitre.id", "rule.mitre.tactic", "location", "full_log"},
	}
	var res struct {
		Hits struct {
			Total struct {
				Value int `json:"value"`
			} `json:"total"`
			Hits []struct {
				Source alertDoc `json:"_source"`
			} `json:"hits"`
		} `json:"hits"`
	}
	if err := c.search(ctx, "wazuh-alerts-*", body, &res); err != nil {
		return nil, 0, err
	}
	out := make([]Event, 0, len(res.Hits.Hits))
	for _, h := range res.Hits.Hits {
		d := h.Source
		t, _ := time.Parse(time.RFC3339Nano, normalizeTime(d.Timestamp))
		log := d.FullLog
		if len(log) > 2000 {
			log = log[:2000] + "…"
		}
		out = append(out, Event{
			Time: t, AgentID: d.Agent.ID, Agent: d.Agent.Name, Level: d.Rule.Level, Severity: Bucket(d.Rule.Level), RuleID: d.Rule.ID,
			Description: d.Rule.Description, Groups: d.Rule.Groups, Mitre: d.Rule.Mitre.ID, Tactics: d.Rule.Mitre.Tactic,
			Location: d.Location, FullLog: log,
		})
	}
	return out, res.Hits.Total.Value, nil
}

// Wazuh writes "2026-11-23T14:33:55.123+0000"; Go wants a colon in the zone offset.
func normalizeTime(s string) string {
	if n := len(s); n > 5 && (s[n-5] == '+' || s[n-5] == '-') && !strings.Contains(s[n-5:], ":") {
		return s[:n-2] + ":" + s[n-2:]
	}
	return s
}

// EventStats summarises events: counts per severity bucket, per agent, the most frequent rules and a histogram.
type EventStats struct {
	Total      int                       `json:"total"`
	BySeverity map[string]int            `json:"bySeverity"`
	ByAgent    map[string]map[string]int `json:"byAgent"` // agent ID → severity → count
	TopRules   []RuleCount               `json:"topRules"`
	Times      []int64                   `json:"times"`  // bucket starts (unix seconds)
	Series     map[string][]int          `json:"series"` // severity → counts per bucket
}

// RuleCount is how often one rule fired.
type RuleCount struct {
	RuleID      string `json:"ruleId"`
	Description string `json:"description"`
	Level       int    `json:"level"`
	Count       int    `json:"count"`
	Agents      int    `json:"agents"`
}

var levelRanges = []any{
	map[string]any{"key": LevelLow, "to": 7},
	map[string]any{"key": LevelMedium, "from": 7, "to": 12},
	map[string]any{"key": LevelHigh, "from": 12, "to": 15},
	map[string]any{"key": LevelCritical, "from": 15},
}

// Stats aggregates events in the query range; step is the histogram interval.
func (c *Client) Stats(ctx context.Context, q EventQuery, step time.Duration) (EventStats, error) {
	st := EventStats{BySeverity: map[string]int{}, ByAgent: map[string]map[string]int{}, TopRules: []RuleCount{}, Series: map[string][]int{}}
	if step <= 0 {
		step = time.Hour
	}
	from := q.From.Truncate(step)
	for t := from; !t.After(q.To); t = t.Add(step) {
		st.Times = append(st.Times, t.Unix())
	}
	for _, l := range []string{LevelLow, LevelMedium, LevelHigh, LevelCritical} {
		st.Series[l] = make([]int, len(st.Times))
	}
	if q.AgentIDs != nil && len(q.AgentIDs) == 0 {
		return st, nil
	}
	body := map[string]any{
		"size":             0,
		"track_total_hits": true,
		"query":            q.query(),
		"aggs": map[string]any{
			"sev": map[string]any{"range": map[string]any{"field": "rule.level", "ranges": levelRanges}},
			"agents": map[string]any{
				"terms": map[string]any{"field": "agent.id", "size": 1000},
				"aggs":  map[string]any{"sev": map[string]any{"range": map[string]any{"field": "rule.level", "ranges": levelRanges}}},
			},
			"rules": map[string]any{
				"terms": map[string]any{"field": "rule.id", "size": 10},
				"aggs": map[string]any{
					"level":  map[string]any{"max": map[string]any{"field": "rule.level"}},
					"desc":   map[string]any{"terms": map[string]any{"field": "rule.description", "size": 1}},
					"agents": map[string]any{"cardinality": map[string]any{"field": "agent.id"}},
				},
			},
			"hist": map[string]any{
				"date_histogram": map[string]any{
					"field": "timestamp", "fixed_interval": fmt.Sprintf("%ds", int(step.Seconds())), "min_doc_count": 1,
				},
				"aggs": map[string]any{"sev": map[string]any{"range": map[string]any{"field": "rule.level", "ranges": levelRanges}}},
			},
		},
	}
	type rangeBuckets struct {
		Buckets []struct {
			Key      string `json:"key"`
			DocCount int    `json:"doc_count"`
		} `json:"buckets"`
	}
	var res struct {
		Hits struct {
			Total struct {
				Value int `json:"value"`
			} `json:"total"`
		} `json:"hits"`
		Aggregations struct {
			Sev    rangeBuckets `json:"sev"`
			Agents struct {
				Buckets []struct {
					Key string       `json:"key"`
					Sev rangeBuckets `json:"sev"`
				} `json:"buckets"`
			} `json:"agents"`
			Rules struct {
				Buckets []struct {
					Key      string `json:"key"`
					DocCount int    `json:"doc_count"`
					Level    struct {
						Value float64 `json:"value"`
					} `json:"level"`
					Desc struct {
						Buckets []struct {
							Key string `json:"key"`
						} `json:"buckets"`
					} `json:"desc"`
					Agents struct {
						Value int `json:"value"`
					} `json:"agents"`
				} `json:"buckets"`
			} `json:"rules"`
			Hist struct {
				Buckets []struct {
					Key int64        `json:"key"` // unix ms
					Sev rangeBuckets `json:"sev"`
				} `json:"buckets"`
			} `json:"hist"`
		} `json:"aggregations"`
	}
	if err := c.search(ctx, "wazuh-alerts-*", body, &res); err != nil {
		return st, err
	}
	st.Total = res.Hits.Total.Value
	for _, b := range res.Aggregations.Sev.Buckets {
		st.BySeverity[b.Key] = b.DocCount
	}
	for _, a := range res.Aggregations.Agents.Buckets {
		m := map[string]int{}
		for _, b := range a.Sev.Buckets {
			if b.DocCount > 0 {
				m[b.Key] = b.DocCount
			}
		}
		st.ByAgent[a.Key] = m
	}
	for _, r := range res.Aggregations.Rules.Buckets {
		rc := RuleCount{RuleID: r.Key, Level: int(r.Level.Value), Count: r.DocCount, Agents: r.Agents.Value}
		if len(r.Desc.Buckets) > 0 {
			rc.Description = r.Desc.Buckets[0].Key
		}
		st.TopRules = append(st.TopRules, rc)
	}
	for _, h := range res.Aggregations.Hist.Buckets {
		i := int((time.UnixMilli(h.Key).Unix() - from.Unix()) / int64(step.Seconds()))
		if i < 0 || i >= len(st.Times) {
			continue
		}
		for _, b := range h.Sev.Buckets {
			st.Series[b.Key][i] += b.DocCount
		}
	}
	return st, nil
}

// RuleHits are events of one rule on one agent since a point in time (for alert rules).
type RuleHits struct {
	AgentID     string
	Agent       string // name
	RuleID      string
	Description string
	Level       int
	Count       int
}

// Recent returns events with at least minLevel since `since`, grouped by agent and rule.
func (c *Client) Recent(ctx context.Context, minLevel int, since time.Time) ([]RuleHits, error) {
	body := map[string]any{
		"size":  0,
		"query": EventQuery{MinLevel: minLevel, From: since, To: c.now()}.query(),
		"aggs": map[string]any{
			"agents": map[string]any{
				"terms": map[string]any{"field": "agent.id", "size": 1000},
				"aggs": map[string]any{
					"name": map[string]any{"terms": map[string]any{"field": "agent.name", "size": 1}},
					"rules": map[string]any{
						"terms": map[string]any{"field": "rule.id", "size": 20},
						"aggs": map[string]any{
							"level": map[string]any{"max": map[string]any{"field": "rule.level"}},
							"desc":  map[string]any{"terms": map[string]any{"field": "rule.description", "size": 1}},
						},
					},
				},
			},
		},
	}
	var res struct {
		Aggregations struct {
			Agents struct {
				Buckets []struct {
					Key  string `json:"key"`
					Name struct {
						Buckets []struct {
							Key string `json:"key"`
						} `json:"buckets"`
					} `json:"name"`
					Rules struct {
						Buckets []struct {
							Key      string `json:"key"`
							DocCount int    `json:"doc_count"`
							Level    struct {
								Value float64 `json:"value"`
							} `json:"level"`
							Desc struct {
								Buckets []struct {
									Key string `json:"key"`
								} `json:"buckets"`
							} `json:"desc"`
						} `json:"buckets"`
					} `json:"rules"`
				} `json:"buckets"`
			} `json:"agents"`
		} `json:"aggregations"`
	}
	if err := c.search(ctx, "wazuh-alerts-*", body, &res); err != nil {
		return nil, err
	}
	var out []RuleHits
	for _, a := range res.Aggregations.Agents.Buckets {
		name := a.Key
		if len(a.Name.Buckets) > 0 {
			name = a.Name.Buckets[0].Key
		}
		for _, r := range a.Rules.Buckets {
			h := RuleHits{AgentID: a.Key, Agent: name, RuleID: r.Key, Level: int(r.Level.Value), Count: r.DocCount}
			if len(r.Desc.Buckets) > 0 {
				h.Description = r.Desc.Buckets[0].Key
			}
			out = append(out, h)
		}
	}
	return out, nil
}

// ---------- vulnerabilities (wazuh-states-vulnerabilities-*) ----------

// Vulnerability severities as stored by Wazuh; everything else counts as pending evaluation.
var vulnSeverities = []string{"Critical", "High", "Medium", "Low"}

// VulnCounts are the vulnerabilities of one agent per severity (lower case keys, plus "pending").
type VulnCounts struct {
	AgentID string         `json:"agentId"`
	Counts  map[string]int `json:"counts"`
	Total   int            `json:"total"`
}

func severityKey(s string) string {
	for _, v := range vulnSeverities {
		if strings.EqualFold(s, v) {
			return strings.ToLower(v)
		}
	}
	return "pending"
}

func agentFilter(agentIDs []string) []any {
	if agentIDs == nil {
		return []any{}
	}
	return []any{map[string]any{"terms": map[string]any{"agent.id": agentIDs}}}
}

// VulnSummary counts vulnerabilities per agent (ID) and severity; nil agentIDs = all agents.
func (c *Client) VulnSummary(ctx context.Context, agentIDs []string) ([]VulnCounts, error) {
	if agentIDs != nil && len(agentIDs) == 0 {
		return []VulnCounts{}, nil
	}
	body := map[string]any{
		"size":  0,
		"query": map[string]any{"bool": map[string]any{"filter": agentFilter(agentIDs)}},
		"aggs": map[string]any{"agents": map[string]any{
			"terms": map[string]any{"field": "agent.id", "size": 10000},
			"aggs":  map[string]any{"sev": map[string]any{"terms": map[string]any{"field": "vulnerability.severity", "size": 10, "missing": "-"}}},
		}},
	}
	var res struct {
		Aggregations struct {
			Agents struct {
				Buckets []struct {
					Key      string `json:"key"`
					DocCount int    `json:"doc_count"`
					Sev      struct {
						Buckets []struct {
							Key      string `json:"key"`
							DocCount int    `json:"doc_count"`
						} `json:"buckets"`
					} `json:"sev"`
				} `json:"buckets"`
			} `json:"agents"`
		} `json:"aggregations"`
	}
	if err := c.search(ctx, "wazuh-states-vulnerabilities-*", body, &res); err != nil {
		return nil, err
	}
	out := []VulnCounts{}
	for _, a := range res.Aggregations.Agents.Buckets {
		vc := VulnCounts{AgentID: a.Key, Counts: map[string]int{}, Total: a.DocCount}
		for _, s := range a.Sev.Buckets {
			vc.Counts[severityKey(s.Key)] += s.DocCount
		}
		out = append(out, vc)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].AgentID < out[j].AgentID })
	return out, nil
}

// Vulnerability is one CVE with the systems and packages it affects.
type Vulnerability struct {
	ID        string   `json:"id"`
	Severity  string   `json:"severity"`
	Score     float64  `json:"score"`
	Packages  []string `json:"packages"` // "name version"
	Agents    []string `json:"agents"`   // names
	AgentIDs  []string `json:"-"`        // IDs, in the order of Agents
	OS        []OS     `json:"-"`        // operating systems of the affected agents
	Remedy    []Remedy `json:"remedy,omitempty"`
	Reference string   `json:"reference,omitempty"`
	Published string   `json:"published,omitempty"`
}

// Remedy tells whether a fixed version of a package exists, from the condition of Wazuh's vulnerability feed
// (vendor data such as Canonical, Red Hat, SUSE, Alpine, Microsoft, or the NVD).
type Remedy struct {
	Package string `json:"package"`
	Status  string `json:"status"`            // fixed (update to Version, or to a newer version if empty), open (no fix yet), unknown
	Version string `json:"version,omitempty"` // fixed: first fixed version; unknown: last known affected version
}

var dateRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

// ParseCondition reads conditions like "Package less than 0.84", "Package greater than or equal to 1.2 and less
// than 1.4", "Package less than or equal to 24.18.0", "Package unfixed" or "Package default status".
func ParseCondition(pkg, cond string) Remedy {
	r := Remedy{Package: pkg, Status: "unknown"}
	c := strings.TrimSpace(cond)
	if strings.Contains(c, "unfixed") {
		r.Status = "open"
		return r
	}
	i := strings.LastIndex(c, "less than ")
	if i < 0 {
		return r
	}
	rest := strings.TrimSpace(c[i+len("less than "):])
	if v, ok := strings.CutPrefix(rest, "or equal to "); ok {
		r.Version = strings.TrimSpace(v)
		return r
	}
	r.Status = "fixed"
	if !dateRe.MatchString(rest) { // NVD sometimes states release dates instead of versions
		r.Version = rest
	}
	return r
}

// OS is an operating system as Wazuh reports it in the vulnerability state (platform e.g. "debian", version "13").
type OS struct {
	Platform, Version string
}

// VulnQuery selects vulnerabilities. AgentIDs nil = all.
type VulnQuery struct {
	AgentIDs   []string
	IDs        []string // only these CVEs (nil = all; empty = none)
	Severities []string // lower case: critical, high, medium, low, pending
	Text       string   // CVE id or package name
	Limit      int
}

// Vulnerabilities lists CVEs (most severe and highest score first) and the number of matching CVEs.
func (c *Client) Vulnerabilities(ctx context.Context, q VulnQuery) ([]Vulnerability, int, error) {
	if (q.AgentIDs != nil && len(q.AgentIDs) == 0) || (q.IDs != nil && len(q.IDs) == 0) {
		return []Vulnerability{}, 0, nil
	}
	if q.Limit <= 0 || q.Limit > 500 {
		q.Limit = 100
	}
	filter := agentFilter(q.AgentIDs)
	if q.IDs != nil {
		filter = append(filter, map[string]any{"terms": map[string]any{"vulnerability.id": q.IDs}})
	}
	var sevs []string
	pending := false
	for _, s := range q.Severities {
		if s == "pending" {
			pending = true
			continue
		}
		for _, v := range vulnSeverities {
			if strings.EqualFold(s, v) {
				sevs = append(sevs, v)
			}
		}
	}
	switch {
	case len(sevs) > 0 && pending:
		filter = append(filter, map[string]any{"bool": map[string]any{"should": []any{
			map[string]any{"terms": map[string]any{"vulnerability.severity": sevs}},
			map[string]any{"bool": map[string]any{"must_not": map[string]any{"terms": map[string]any{"vulnerability.severity": vulnSeverities}}}},
		}, "minimum_should_match": 1}})
	case len(sevs) > 0:
		filter = append(filter, map[string]any{"terms": map[string]any{"vulnerability.severity": sevs}})
	case pending:
		filter = append(filter, map[string]any{"bool": map[string]any{"must_not": map[string]any{"terms": map[string]any{"vulnerability.severity": vulnSeverities}}}})
	}
	if t := strings.TrimSpace(q.Text); t != "" {
		filter = append(filter, map[string]any{"bool": map[string]any{"should": []any{
			map[string]any{"wildcard": map[string]any{"vulnerability.id": map[string]any{"value": "*" + strings.ToUpper(t) + "*"}}},
			map[string]any{"wildcard": map[string]any{"package.name": map[string]any{"value": "*" + strings.ToLower(t) + "*"}}},
		}, "minimum_should_match": 1}})
	}
	body := map[string]any{
		"size":  0,
		"query": map[string]any{"bool": map[string]any{"filter": filter}},
		"aggs": map[string]any{
			"count": map[string]any{"cardinality": map[string]any{"field": "vulnerability.id", "precision_threshold": 10000}},
			"cves": map[string]any{
				"terms": map[string]any{"field": "vulnerability.id", "size": q.Limit, "order": []any{
					map[string]any{"score": "desc"}, map[string]any{"_count": "desc"},
				}},
				"aggs": map[string]any{
					"score":     map[string]any{"max": map[string]any{"field": "vulnerability.score.base"}},
					"severity":  map[string]any{"terms": map[string]any{"field": "vulnerability.severity", "size": 1, "missing": "-"}},
					"agents":    map[string]any{"multi_terms": map[string]any{"terms": []any{map[string]any{"field": "agent.id"}, map[string]any{"field": "agent.name"}}, "size": 50}},
					"packages":  map[string]any{"multi_terms": map[string]any{"terms": []any{map[string]any{"field": "package.name"}, map[string]any{"field": "package.version"}}, "size": 10}},
					"remedy":    map[string]any{"multi_terms": map[string]any{"terms": []any{map[string]any{"field": "package.name"}, map[string]any{"field": "vulnerability.scanner.condition"}}, "size": 10}},
					"reference": map[string]any{"terms": map[string]any{"field": "vulnerability.reference", "size": 1}},
					"published": map[string]any{"min": map[string]any{"field": "vulnerability.published_at"}},
					"os": map[string]any{"terms": map[string]any{"field": "host.os.platform", "size": 10}, "aggs": map[string]any{
						"version": map[string]any{"terms": map[string]any{"field": "host.os.version", "size": 10}},
					}},
				},
			},
		},
	}
	type keyed struct {
		Buckets []struct {
			Key       any    `json:"key"`
			KeyString string `json:"key_as_string"`
		} `json:"buckets"`
	}
	var res struct {
		Aggregations struct {
			Count struct {
				Value int `json:"value"`
			} `json:"count"`
			CVEs struct {
				Buckets []struct {
					Key   string `json:"key"`
					Score struct {
						Value *float64 `json:"value"`
					} `json:"score"`
					Severity  keyed `json:"severity"`
					Agents    keyed `json:"agents"`
					Packages  keyed `json:"packages"`
					Remedy    keyed `json:"remedy"`
					Reference keyed `json:"reference"`
					Published struct {
						ValueString string `json:"value_as_string"`
					} `json:"published"`
					OS struct {
						Buckets []struct {
							Key     string `json:"key"`
							Version keyed  `json:"version"`
						} `json:"buckets"`
					} `json:"os"`
				} `json:"buckets"`
			} `json:"cves"`
		} `json:"aggregations"`
	}
	if err := c.search(ctx, "wazuh-states-vulnerabilities-*", body, &res); err != nil {
		return nil, 0, err
	}
	str := func(k keyed) []string {
		out := []string{}
		for _, b := range k.Buckets {
			switch v := b.Key.(type) {
			case string:
				out = append(out, v)
			case []any:
				parts := make([]string, 0, len(v))
				for _, p := range v {
					parts = append(parts, fmt.Sprint(p))
				}
				out = append(out, strings.Join(parts, " "))
			default:
				out = append(out, fmt.Sprint(v))
			}
		}
		return out
	}
	out := make([]Vulnerability, 0, len(res.Aggregations.CVEs.Buckets))
	for _, b := range res.Aggregations.CVEs.Buckets {
		v := Vulnerability{ID: b.Key, Agents: []string{}, Packages: str(b.Packages), Severity: "pending"}
		for _, ab := range b.Agents.Buckets {
			if parts, _ := ab.Key.([]any); len(parts) == 2 {
				v.AgentIDs = append(v.AgentIDs, fmt.Sprint(parts[0]))
				v.Agents = append(v.Agents, fmt.Sprint(parts[1]))
			}
		}
		if b.Score.Value != nil {
			v.Score = *b.Score.Value
		}
		if s := str(b.Severity); len(s) > 0 {
			v.Severity = severityKey(s[0])
		}
		if r := str(b.Reference); len(r) > 0 {
			v.Reference = r[0]
		}
		if len(b.Published.ValueString) >= 10 {
			v.Published = b.Published.ValueString[:10]
		}
		for _, o := range b.OS.Buckets {
			for _, ver := range str(o.Version) {
				v.OS = append(v.OS, OS{Platform: o.Key, Version: ver})
			}
		}
		seen := map[Remedy]bool{}
		for _, rb := range b.Remedy.Buckets {
			parts, _ := rb.Key.([]any)
			if len(parts) != 2 {
				continue
			}
			pkg, _ := parts[0].(string)
			cond, _ := parts[1].(string)
			r := ParseCondition(pkg, cond)
			if !seen[r] {
				seen[r] = true
				v.Remedy = append(v.Remedy, r)
			}
		}
		out = append(out, v)
	}
	sevRank := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "pending": 4}
	sort.SliceStable(out, func(i, j int) bool {
		if sevRank[out[i].Severity] != sevRank[out[j].Severity] {
			return sevRank[out[i].Severity] < sevRank[out[j].Severity]
		}
		return out[i].Score > out[j].Score
	})
	return out, res.Aggregations.Count.Value, nil
}

// CVEs lists all CVE ids present in the monitored systems (for threat intelligence).
func (c *Client) CVEs(ctx context.Context) ([]string, error) {
	body := map[string]any{"size": 0, "aggs": map[string]any{"c": map[string]any{"terms": map[string]any{"field": "vulnerability.id", "size": maxCVEs}}}}
	var res struct {
		Aggregations struct {
			C struct {
				Buckets []struct {
					Key string `json:"key"`
				} `json:"buckets"`
			} `json:"c"`
		} `json:"aggregations"`
	}
	if err := c.search(ctx, "wazuh-states-vulnerabilities-*", body, &res); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(res.Aggregations.C.Buckets))
	for _, b := range res.Aggregations.C.Buckets {
		out = append(out, b.Key)
	}
	return out, nil
}

// AgentVuln is one CVE on one agent with its severity (lower case, "pending" when Wazuh has none).
type AgentVuln struct {
	AgentID  string
	CVE      string
	Severity string
}

// maxCVEs is the size of the CVEs aggregation: a result of this length may be cut off.
const maxCVEs = 65000

// CVEsTruncated reports whether a CVEs result may be incomplete.
func CVEsTruncated(list []string) bool { return len(list) >= maxCVEs }

// agentVulnPages limits AgentVulns to 1000 pages of 1000 (agent, CVE) pairs.
const agentVulnPages = 1000

// AgentVulns lists every (agent, CVE) pair of the given agents whose severity is one of severities (lower case) or
// whose CVE is one of ids. Unlike Vulnerabilities nothing is cut off: the pairs are paged with a composite
// aggregation. complete is false only when the page limit was reached.
func (c *Client) AgentVulns(ctx context.Context, agentIDs, severities, ids []string) (list []AgentVuln, complete bool, err error) {
	if len(agentIDs) == 0 || len(severities)+len(ids) == 0 {
		return []AgentVuln{}, true, nil
	}
	var sevs []string
	for _, s := range severities {
		for _, v := range vulnSeverities {
			if strings.EqualFold(s, v) {
				sevs = append(sevs, v)
			}
		}
	}
	var should []any
	if len(sevs) > 0 {
		should = append(should, map[string]any{"terms": map[string]any{"vulnerability.severity": sevs}})
	}
	if len(ids) > 0 {
		should = append(should, map[string]any{"terms": map[string]any{"vulnerability.id": ids}})
	}
	query := map[string]any{"bool": map[string]any{"filter": agentFilter(agentIDs), "should": should, "minimum_should_match": 1}}
	var after map[string]any
	out := []AgentVuln{}
	for range agentVulnPages {
		comp := map[string]any{
			"size": 1000,
			"sources": []any{
				map[string]any{"agent": map[string]any{"terms": map[string]any{"field": "agent.id"}}},
				map[string]any{"cve": map[string]any{"terms": map[string]any{"field": "vulnerability.id"}}},
				map[string]any{"sev": map[string]any{"terms": map[string]any{"field": "vulnerability.severity", "missing_bucket": true}}},
			},
		}
		if after != nil {
			comp["after"] = after
		}
		body := map[string]any{"size": 0, "query": query, "aggs": map[string]any{"pairs": map[string]any{"composite": comp}}}
		var res struct {
			Aggregations struct {
				Pairs struct {
					AfterKey map[string]any `json:"after_key"`
					Buckets  []struct {
						Key struct {
							Agent string  `json:"agent"`
							CVE   string  `json:"cve"`
							Sev   *string `json:"sev"`
						} `json:"key"`
					} `json:"buckets"`
				} `json:"pairs"`
			} `json:"aggregations"`
		}
		if err := c.search(ctx, "wazuh-states-vulnerabilities-*", body, &res); err != nil {
			return nil, false, err
		}
		for _, b := range res.Aggregations.Pairs.Buckets {
			sev := "pending"
			if b.Key.Sev != nil {
				sev = severityKey(*b.Key.Sev)
			}
			out = append(out, AgentVuln{AgentID: b.Key.Agent, CVE: b.Key.CVE, Severity: sev})
		}
		if len(res.Aggregations.Pairs.Buckets) == 0 || res.Aggregations.Pairs.AfterKey == nil {
			return out, true, nil
		}
		after = res.Aggregations.Pairs.AfterKey
	}
	return out, false, nil
}

// AgentCVE is one vulnerability on one agent.
type AgentCVE struct {
	AgentID string
	Agent   string // name
	CVE     string
	Score   float64
}

// ---------- inventory (syscollector) ----------

// SystemOS is the operating system of an agent from the system inventory.
type SystemOS struct {
	AgentID, Agent, Name, Platform, Version, Major, Minor, Full string
}

// Systems lists the operating systems of the agents (nil agentIDs = all agents).
func (c *Client) Systems(ctx context.Context, agentIDs []string) ([]SystemOS, error) {
	if agentIDs != nil && len(agentIDs) == 0 {
		return []SystemOS{}, nil
	}
	body := map[string]any{
		"size":    10000,
		"_source": []string{"agent.id", "agent.name", "host.os"},
		"query":   map[string]any{"bool": map[string]any{"filter": agentFilter(agentIDs)}},
	}
	var res struct {
		Hits struct {
			Hits []struct {
				Source struct {
					Agent struct {
						ID   string `json:"id"`
						Name string `json:"name"`
					} `json:"agent"`
					Host struct {
						OS struct {
							Name     string `json:"name"`
							Platform string `json:"platform"`
							Version  string `json:"version"`
							Major    string `json:"major"`
							Minor    string `json:"minor"`
							Full     string `json:"full"`
						} `json:"os"`
					} `json:"host"`
				} `json:"_source"`
			} `json:"hits"`
		} `json:"hits"`
	}
	if err := c.search(ctx, "wazuh-states-inventory-system-*", body, &res); err != nil {
		return nil, err
	}
	out := make([]SystemOS, 0, len(res.Hits.Hits))
	for _, h := range res.Hits.Hits {
		o := h.Source.Host.OS
		out = append(out, SystemOS{AgentID: h.Source.Agent.ID, Agent: h.Source.Agent.Name, Name: o.Name, Platform: o.Platform, Version: o.Version, Major: o.Major, Minor: o.Minor, Full: o.Full})
	}
	return out, nil
}

// Package is an installed package of an agent.
type Package struct {
	AgentID, Agent, Name, Version string
}

// Packages lists installed packages whose name starts with one of the prefixes or equals one of the names
// (nil agentIDs = all agents).
func (c *Client) Packages(ctx context.Context, agentIDs, prefixes, names []string) ([]Package, error) {
	if (agentIDs != nil && len(agentIDs) == 0) || len(prefixes)+len(names) == 0 {
		return []Package{}, nil
	}
	var should []any
	for _, p := range prefixes {
		should = append(should, map[string]any{"prefix": map[string]any{"package.name": p}})
	}
	if len(names) > 0 {
		should = append(should, map[string]any{"terms": map[string]any{"package.name": names}})
	}
	body := map[string]any{
		"size":    10000,
		"_source": []string{"agent.id", "agent.name", "package.name", "package.version"},
		"query": map[string]any{"bool": map[string]any{
			"filter":               agentFilter(agentIDs),
			"should":               should,
			"minimum_should_match": 1,
		}},
	}
	var res struct {
		Hits struct {
			Hits []struct {
				Source struct {
					Agent struct {
						ID   string `json:"id"`
						Name string `json:"name"`
					} `json:"agent"`
					Package struct {
						Name    string `json:"name"`
						Version string `json:"version"`
					} `json:"package"`
				} `json:"_source"`
			} `json:"hits"`
		} `json:"hits"`
	}
	if err := c.search(ctx, "wazuh-states-inventory-packages-*", body, &res); err != nil {
		return nil, err
	}
	out := make([]Package, 0, len(res.Hits.Hits))
	for _, h := range res.Hits.Hits {
		out = append(out, Package{AgentID: h.Source.Agent.ID, Agent: h.Source.Agent.Name, Name: h.Source.Package.Name, Version: h.Source.Package.Version})
	}
	return out, nil
}

// ---------- agents (Wazuh API) ----------

// Agent is a Wazuh agent as listed by the API.
type Agent struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	Status        string    `json:"status"` // active, disconnected, pending, never_connected
	Version       string    `json:"version"`
	OS            string    `json:"os"`
	IP            string    `json:"ip"`
	LastKeepAlive time.Time `json:"lastKeepAlive"`
	Groups        []string  `json:"groups,omitempty"` // Wazuh agent groups, e.g. ironwatch-<tenant>
}

// Agents lists the Wazuh agents (without the manager itself).
func (c *Client) Agents(ctx context.Context) ([]Agent, error) {
	token, err := c.apiToken(ctx)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.APIURL+"/agents?limit=10000&select=id,name,status,version,os.name,os.version,ip,lastKeepAlive,group", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := c.api.Do(req)
	if err != nil {
		return nil, err
	}
	defer drain(resp)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("wazuh agents: HTTP %d", resp.StatusCode)
	}
	var res struct {
		Data struct {
			Items []struct {
				ID      string `json:"id"`
				Name    string `json:"name"`
				Status  string `json:"status"`
				Version string `json:"version"`
				IP      string `json:"ip"`
				OS      struct {
					Name    string `json:"name"`
					Version string `json:"version"`
				} `json:"os"`
				LastKeepAlive string   `json:"lastKeepAlive"`
				Group         []string `json:"group"`
			} `json:"affected_items"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return nil, err
	}
	out := []Agent{}
	for _, a := range res.Data.Items {
		if a.ID == "000" {
			continue
		}
		t, _ := time.Parse(time.RFC3339, a.LastKeepAlive)
		out = append(out, Agent{ID: a.ID, Name: a.Name, Status: a.Status, Version: strings.TrimPrefix(a.Version, "Wazuh "),
			OS: strings.TrimSpace(a.OS.Name + " " + a.OS.Version), IP: a.IP, LastKeepAlive: t, Groups: a.Group})
	}
	return out, nil
}

// SCAResult is the latest result of one configuration audit policy (Wazuh SCA, e.g. a CIS benchmark) on an agent.
type SCAResult struct {
	AgentID  string    `json:"agentId"`
	PolicyID string    `json:"policyId"`
	Name     string    `json:"name"`
	Pass     int       `json:"pass"`
	Fail     int       `json:"fail"`
	Invalid  int       `json:"invalid"`
	Total    int       `json:"total"`
	Score    int       `json:"score"` // percent of passed among the applicable checks
	EndScan  time.Time `json:"endScan"`
}

// SCA reads the configuration audit results of the given agents from the Wazuh API (one request per agent, four
// at a time). An agent without results (not scanned yet) has none; an agent whose request fails makes the result
// partial: the results of the others are returned together with an error naming how many failed.
func (c *Client) SCA(ctx context.Context, agentIDs []string) ([]SCAResult, error) {
	if len(agentIDs) == 0 {
		return []SCAResult{}, nil
	}
	token, err := c.apiToken(ctx)
	if err != nil {
		return nil, err
	}
	results := make([][]SCAResult, len(agentIDs))
	errs := make([]error, len(agentIDs))
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for i, id := range agentIDs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i], errs[i] = c.agentSCA(ctx, token, id)
		}()
	}
	wg.Wait()
	out := []SCAResult{}
	failed := 0
	var first error
	for i, r := range results {
		if errs[i] != nil {
			failed++
			if first == nil {
				first = errs[i]
			}
			continue
		}
		out = append(out, r...)
	}
	if failed > 0 {
		return out, fmt.Errorf("configuration audit of %d of %d agents not readable: %w", failed, len(agentIDs), first)
	}
	return out, nil
}

var agentIDRe = regexp.MustCompile(`^[0-9]{3,8}$`)

func (c *Client) agentSCA(ctx context.Context, token, agentID string) ([]SCAResult, error) {
	if !agentIDRe.MatchString(agentID) {
		return nil, fmt.Errorf("invalid agent ID %q", agentID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.APIURL+"/sca/"+agentID+"?limit=100", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := c.api.Do(req)
	if err != nil {
		return nil, err
	}
	defer drain(resp)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("wazuh sca %s: HTTP %d", agentID, resp.StatusCode)
	}
	var res struct {
		Data struct {
			Items []struct {
				PolicyID string `json:"policy_id"`
				Name     string `json:"name"`
				Pass     int    `json:"pass"`
				Fail     int    `json:"fail"`
				Invalid  int    `json:"invalid"`
				Total    int    `json:"total_checks"`
				Score    int    `json:"score"`
				EndScan  string `json:"end_scan"`
			} `json:"affected_items"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return nil, fmt.Errorf("wazuh sca %s: %w", agentID, err)
	}
	out := make([]SCAResult, 0, len(res.Data.Items))
	for _, p := range res.Data.Items {
		if p.Pass+p.Fail == 0 {
			continue // not evaluated (yet)
		}
		t, _ := time.Parse(time.RFC3339, p.EndScan)
		out = append(out, SCAResult{AgentID: agentID, PolicyID: p.PolicyID, Name: p.Name, Pass: p.Pass, Fail: p.Fail,
			Invalid: p.Invalid, Total: p.Total, Score: p.Score, EndScan: t})
	}
	return out, nil
}

func (c *Client) apiToken(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.APIURL+"/security/user/authenticate", nil)
	if err != nil {
		return "", err
	}
	req.SetBasicAuth(c.cfg.APIUser, c.cfg.APIPassword)
	resp, err := c.api.Do(req)
	if err != nil {
		return "", err
	}
	defer drain(resp)
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("wazuh API login: HTTP %d", resp.StatusCode)
	}
	var auth struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&auth); err != nil || auth.Data.Token == "" {
		return "", fmt.Errorf("wazuh API login: no token")
	}
	return auth.Data.Token, nil
}

// ---------- transport ----------

func (c *Client) search(ctx context.Context, index string, body any, out any) error {
	if !c.Available() {
		return ErrUnavailable
	}
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.IndexerURL+"/"+index+"/_search?ignore_unavailable=true&allow_no_indices=true", bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.SetBasicAuth(c.cfg.IndexerUser, c.cfg.IndexerPassword)
	resp, err := c.indexer.Do(req)
	if err != nil {
		return err
	}
	defer drain(resp)
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 500))
		return fmt.Errorf("wazuh indexer %s: HTTP %d: %s", index, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// ErrUnavailable is returned when the security module is not configured.
var ErrUnavailable = errors.New("security module not available")

func drain(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
}
