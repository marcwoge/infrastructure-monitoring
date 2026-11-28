// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"ironwatch/internal/logquery"
	"ironwatch/internal/store"
	"ironwatch/internal/upstream"
)

var logFacets = []string{"tenant", "host", "source", "level"}

const (
	logLimitDefault = 200
	logLimitMax     = 1000
	logContextLines = 25
	logHitsBuckets  = 120
	maxSavedParams  = 4 << 10
)

type logFilter = logquery.Filter

func levelClass(level string) string { return logquery.LevelClass(level) }

// logsQuery builds the LogsQL filter for f, always restricted to the user's tenants.
func logsQuery(sc scope, f logFilter) string { return logquery.Build(sc.logsFilter(), f) }

func parseLogFilter(q url.Values) logFilter {
	return logFilter{
		Tenants: nonEmpty(q["tenant"]),
		Hosts:   nonEmpty(q["host"]),
		Sources: nonEmpty(q["source"]),
		Levels:  nonEmpty(q["level"]),
		Text:    strings.TrimSpace(q.Get("q")),
	}
}

func nonEmpty(in []string) []string {
	var out []string
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" && len(out) < 50 {
			out = append(out, s)
		}
	}
	return out
}

// logWindow resolves start/end (RFC3339 or the range parameter, ending now).
func logWindow(r *http.Request) (time.Time, time.Time, bool) {
	q := r.URL.Query()
	end := time.Now()
	if e := q.Get("end"); e != "" {
		t, err := time.Parse(time.RFC3339Nano, e)
		if err != nil {
			return time.Time{}, time.Time{}, false
		}
		end = t
	}
	if s := q.Get("start"); s != "" {
		t, err := time.Parse(time.RFC3339Nano, s)
		if err != nil || !t.Before(end) {
			return time.Time{}, time.Time{}, false
		}
		return t, end, true
	}
	return end.Add(-parseRange(r, "1h").dur), end, true
}

// hitsGrid spans [start, end] with about logHitsBuckets buckets.
func hitsGrid(start, end time.Time) grid {
	step := end.Sub(start) / logHitsBuckets
	step = max(step.Truncate(time.Second), time.Second)
	gs := start.Truncate(step)
	return grid{start: gs, step: step, n: int(end.Sub(gs)/step) + 1}
}

func (s *Server) searchLogs(w http.ResponseWriter, r *http.Request) {
	if !s.dataAvailable(w) {
		return
	}
	start, end, ok := logWindow(r)
	if !ok {
		apiError(w, http.StatusBadRequest, "bad_request", "invalid start/end")
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 {
		limit = logLimitDefault
	}
	limit = min(limit, logLimitMax)
	sc := requestScope(r)
	query := logsQuery(sc, parseLogFilter(q))

	entries, err := s.opt.Data.Logs(r.Context(), query+" | sort by (_time desc) limit "+strconv.Itoa(limit), start, end, limit)
	if err != nil {
		s.upstreamError(w, err)
		return
	}
	resp := map[string]any{"query": query, "entries": entries, "truncated": len(entries) >= limit}

	if q.Get("hits") != "0" {
		g := hitsGrid(start, end)
		hits, err := s.opt.Data.LogHits(r.Context(), query, start, end, g.step, "level")
		if err != nil {
			s.upstreamError(w, err)
			return
		}
		classes := map[string][]*float64{}
		for _, c := range logquery.Classes {
			classes[c] = g.zeros()
		}
		var total int64
		for _, h := range hits {
			dst := classes[levelClass(h.Fields["level"])]
			for i, ts := range h.Timestamps {
				if k := g.index(ts.Truncate(g.step)); k >= 0 && k < g.n {
					*dst[k] += float64(h.Values[i])
				}
				total += h.Values[i]
			}
		}
		resp["hits"] = map[string]any{"times": g.times(), "step": int64(g.step.Seconds()), "series": classes, "total": total}
	}
	writeJSON(w, http.StatusOK, resp)
}

// logFacets returns the most frequent values of the filterable fields; each facet
// ignores its own filter so that all alternatives stay selectable.
func (s *Server) logFacets(w http.ResponseWriter, r *http.Request) {
	if !s.dataAvailable(w) {
		return
	}
	start, end, ok := logWindow(r)
	if !ok {
		apiError(w, http.StatusBadRequest, "bad_request", "invalid start/end")
		return
	}
	sc := requestScope(r)
	base := parseLogFilter(r.URL.Query())
	out := map[string][]upstream.FieldValue{}
	var firstErr error
	fns := make([]func(), 0, len(logFacets))
	results := make([][]upstream.FieldValue, len(logFacets))
	errs := make([]error, len(logFacets))
	for i, field := range logFacets {
		f := base
		switch field {
		case "tenant":
			f.Tenants = nil
		case "host":
			f.Hosts = nil
		case "source":
			f.Sources = nil
		case "level":
			f.Levels = nil
		}
		fns = append(fns, func() {
			results[i], errs[i] = s.opt.Data.LogFieldValues(r.Context(), logsQuery(sc, f), field, start, end, 50)
		})
	}
	runAll(fns...)
	for i, field := range logFacets {
		if errs[i] != nil {
			firstErr = errs[i]
			continue
		}
		vals := results[i]
		if field == "level" {
			vals = levelClasses(vals)
		}
		if field == "tenant" && !sc.all {
			vals = slices.DeleteFunc(vals, func(v upstream.FieldValue) bool { return !sc.allows(v.Value) })
		}
		out[field] = vals
	}
	if len(out) == 0 && firstErr != nil {
		s.upstreamError(w, firstErr)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"facets": out})
}

func levelClasses(vals []upstream.FieldValue) []upstream.FieldValue {
	sum := map[string]int64{}
	for _, v := range vals {
		sum[levelClass(v.Value)] += v.Hits
	}
	out := []upstream.FieldValue{}
	for _, c := range logquery.Classes {
		if sum[c] > 0 {
			out = append(out, upstream.FieldValue{Value: c, Hits: sum[c]})
		}
	}
	return out
}

var streamIDPattern = regexp.MustCompile(`^[0-9a-f]{16,64}$`)

// logContext returns the lines around one entry of the same stream (same host and source).
func (s *Server) logContext(w http.ResponseWriter, r *http.Request) {
	if !s.dataAvailable(w) {
		return
	}
	q := r.URL.Query()
	id := q.Get("stream_id")
	at, err := time.Parse(time.RFC3339Nano, q.Get("time"))
	if !streamIDPattern.MatchString(id) || err != nil {
		apiError(w, http.StatusBadRequest, "bad_request", "stream_id and time required")
		return
	}
	query := "_stream_id:" + id
	if sf := requestScope(r).logsFilter(); sf != "" {
		query = sf + " " + query
	}
	lim := strconv.Itoa(logContextLines)
	// VictoriaLogs treats end as exclusive and start as inclusive: the entry itself is the first "after" line
	before, err := s.opt.Data.Logs(r.Context(), query+" | sort by (_time desc) limit "+lim, at.Add(-24*time.Hour), at, logContextLines)
	if err != nil {
		s.upstreamError(w, err)
		return
	}
	after, err := s.opt.Data.Logs(r.Context(), query+" | sort by (_time) limit "+lim, at, at.Add(24*time.Hour), logContextLines)
	if err != nil {
		s.upstreamError(w, err)
		return
	}
	slices.Reverse(before)
	writeJSON(w, http.StatusOK, map[string]any{"before": before, "after": after})
}

// ---------- saved searches ----------

func (s *Server) listSavedSearches(w http.ResponseWriter, r *http.Request) {
	list, err := s.opt.Store.ListSavedSearches(r.Context(), currentUser(r).ID)
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"searches": list})
}

func (s *Server) saveSearch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name   string          `json:"name"`
		Params json.RawMessage `json:"params"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || utf8.RuneCountInString(req.Name) > 80 {
		fieldError(w, "name", "1-80 characters")
		return
	}
	var obj map[string]any
	if len(req.Params) > maxSavedParams || json.Unmarshal(req.Params, &obj) != nil || obj == nil {
		fieldError(w, "params", "JSON object")
		return
	}
	ss, err := s.opt.Store.SaveSearch(r.Context(), currentUser(r).ID, req.Name, req.Params)
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ss)
}

func (s *Server) deleteSavedSearch(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	err := s.opt.Store.DeleteSavedSearch(r.Context(), currentUser(r).ID, id)
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "not_found", "")
		return
	}
	if err != nil {
		s.internalError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
