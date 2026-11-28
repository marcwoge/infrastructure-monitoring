// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package alerting

import (
	"context"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"ironwatch/internal/logquery"
	"ironwatch/internal/store"
	"ironwatch/internal/upstream"
)

// LogSource runs LogsQL queries (implemented by upstream.Client).
type LogSource interface {
	Logs(ctx context.Context, query string, start, end time.Time, limit int) ([]upstream.LogEntry, error)
}

const (
	logRuleMaxHosts = 50  // alerts per rule and cycle
	logSampleLines  = 3   // matching lines in notifications
	logSampleChars  = 300 // per line
)

// IsLogRule reports whether kind belongs to a log rule ("log.<id>").
func IsLogRule(kind string) bool { return strings.HasPrefix(kind, store.LogRuleKindPrefix) }

// LogMatch is the number of matching entries of a log search on one system, with the latest lines.
type LogMatch struct {
	Tenant  string   `json:"tenant"`
	Host    string   `json:"host"`
	Count   int      `json:"count"`
	Samples []string `json:"samples"`
}

// MatchLogs counts the entries matching f per system in [start, end) and returns those with at least threshold,
// most matches first, each with its latest lines. restrict limits the search (e.g. to the user's tenants).
func MatchLogs(ctx context.Context, src LogSource, restrict string, f logquery.Filter, threshold int, start, end time.Time) ([]LogMatch, error) {
	q := logquery.Build(restrict, f)
	rows, err := src.Logs(ctx, q+" | stats by (tenant, host) count() hits | sort by (hits desc) limit "+strconv.Itoa(logRuleMaxHosts*4), start, end, logRuleMaxHosts*4)
	if err != nil {
		return nil, err
	}
	var out []LogMatch
	for _, r := range rows {
		n, _ := strconv.Atoi(r["hits"])
		if n < threshold || len(out) >= logRuleMaxHosts {
			continue
		}
		m := LogMatch{Tenant: r["tenant"], Host: r["host"], Count: n}
		lines, err := src.Logs(ctx, q+" tenant:="+strconv.Quote(m.Tenant)+" host:="+strconv.Quote(m.Host)+
			" | sort by (_time desc) limit "+strconv.Itoa(logSampleLines), start, end, logSampleLines)
		if err != nil {
			return nil, err
		}
		for _, e := range lines {
			m.Samples = append(m.Samples, sampleLine(e))
		}
		out = append(out, m)
	}
	return out, nil
}

// sampleLine formats a log entry as "15:04:05 UTC [source] message", shortened.
func sampleLine(e upstream.LogEntry) string {
	var b strings.Builder
	if t, err := time.Parse(time.RFC3339Nano, e["_time"]); err == nil {
		b.WriteString(t.UTC().Format("15:04:05 UTC "))
	}
	if src := e["source"]; src != "" {
		b.WriteString("[" + src + "] ")
	}
	msg := strings.Join(strings.Fields(e["_msg"]), " ")
	if utf8.RuneCountInString(msg) > logSampleChars {
		msg = string([]rune(msg)[:logSampleChars]) + " …"
	}
	b.WriteString(msg)
	return b.String()
}

// logViolations evaluates one log rule: one violation per system with at least Threshold matches in the window.
func logViolations(ctx context.Context, src Source, l store.LogRule, hosts []store.HostRecord, now time.Time) ([]Violation, error) {
	ls, ok := src.(LogSource)
	if !ok {
		return nil, nil
	}
	matches, err := MatchLogs(ctx, ls, "", l.Filter, l.Threshold, now.Add(-time.Duration(l.WindowMinutes)*time.Minute), now)
	if err != nil {
		return nil, err
	}
	site := map[string]string{}
	for _, h := range hosts {
		site[h.Tenant+"|"+strings.ToLower(h.Host)] = h.Site
	}
	out := make([]Violation, 0, len(matches))
	for _, m := range matches {
		out = append(out, Violation{Tenant: m.Tenant, Site: site[m.Tenant+"|"+strings.ToLower(m.Host)], Host: m.Host,
			Subject: l.Name, Value: float64(m.Count), Details: strings.Join(m.Samples, "\n")})
	}
	return out, nil
}
