// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package server

import (
	"context"
	"errors"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"ironwatch/internal/upstream"
)

// DataSource is the read access to metrics and logs the dashboard views need
// (implemented by upstream.Client, faked in tests).
type DataSource interface {
	QueryFiltered(ctx context.Context, query, filter string) ([]upstream.Sample, error)
	QueryRange(ctx context.Context, query string, start, end time.Time, step time.Duration, filter string) ([]upstream.Series, error)
	Logs(ctx context.Context, query string, start, end time.Time, limit int) ([]upstream.LogEntry, error)
	LogHits(ctx context.Context, query string, start, end time.Time, step time.Duration, field string) ([]upstream.HitsSeries, error)
	LogFieldValues(ctx context.Context, query, field string, start, end time.Time, limit int) ([]upstream.FieldValue, error)
}

// timeRange is a selectable view range with a step that yields ~240 points.
type timeRange struct {
	name string
	dur  time.Duration
	step time.Duration
}

var timeRanges = []timeRange{
	{"1h", time.Hour, 30 * time.Second},
	{"6h", 6 * time.Hour, 90 * time.Second},
	{"24h", 24 * time.Hour, 6 * time.Minute},
	{"7d", 7 * 24 * time.Hour, 42 * time.Minute},
	{"30d", 30 * 24 * time.Hour, 3 * time.Hour},
}

func parseRange(r *http.Request, def string) timeRange {
	name := r.URL.Query().Get("range")
	if name == "" {
		name = def
	}
	for _, tr := range timeRanges {
		if tr.name == name {
			return tr
		}
	}
	return timeRanges[2]
}

// grid is the common time axis of all series in one response (uPlot needs aligned data).
type grid struct {
	start time.Time
	step  time.Duration
	n     int
}

func newGrid(tr timeRange, now time.Time) grid {
	end := now.Truncate(tr.step)
	return grid{start: end.Add(-tr.dur), step: tr.step, n: int(tr.dur/tr.step) + 1}
}

func (g grid) end() time.Time { return g.start.Add(time.Duration(g.n-1) * g.step) }

func (g grid) times() []int64 {
	out := make([]int64, g.n)
	for i := range out {
		out[i] = g.start.Add(time.Duration(i) * g.step).Unix()
	}
	return out
}

func (g grid) index(t time.Time) int {
	return int(math.Round(float64(t.Sub(g.start)) / float64(g.step)))
}

// align maps a series onto the grid; missing points are null.
func (g grid) align(s upstream.Series) []*float64 {
	out := make([]*float64, g.n)
	for i, ts := range s.Times {
		if k := g.index(time.Unix(ts, 0)); k >= 0 && k < g.n {
			v := round2(s.Values[i])
			out[k] = &v
		}
	}
	return out
}

func (g grid) zeros() []*float64 {
	out := make([]*float64, g.n)
	for i := range out {
		z := 0.0
		out[i] = &z
	}
	return out
}

// window is the lookback for rate()/deriv() so that coarse steps still cover all samples.
func (g grid) window() string {
	w := g.step
	if w < 5*time.Minute {
		w = 5 * time.Minute
	}
	return strconv.FormatInt(int64(w.Seconds()), 10) + "s"
}

// withWindow replaces the fixed 5m lookback of the shared usage queries.
func withWindow(query, window string) string {
	return strings.ReplaceAll(query, "[5m]", "["+window+"]")
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }

// stats summarises a set of per-host values.
type stats struct {
	Count  int      `json:"count"`
	Median *float64 `json:"median"`
	Avg    *float64 `json:"avg"`
	Max    *float64 `json:"max"`
}

func summarize(values []float64) stats {
	st := stats{Count: len(values)}
	if len(values) == 0 {
		return st
	}
	v := append([]float64(nil), values...)
	sort.Float64s(v)
	med := v[len(v)/2]
	if len(v)%2 == 0 {
		med = (v[len(v)/2-1] + v[len(v)/2]) / 2
	}
	sum := 0.0
	for _, x := range v {
		sum += x
	}
	med, avg, mx := round2(med), round2(sum/float64(len(v))), round2(v[len(v)-1])
	st.Median, st.Avg, st.Max = &med, &avg, &mx
	return st
}

// labelFilter builds a VictoriaMetrics extra_filters selector from exact label values.
func labelFilter(pairs ...string) string {
	parts := make([]string, 0, len(pairs)/2)
	for i := 0; i+1 < len(pairs); i += 2 {
		parts = append(parts, pairs[i]+"="+strconv.Quote(pairs[i+1]))
	}
	return "{" + strings.Join(parts, ",") + "}"
}

// scopeFilter is the extra_filters selector for the user's tenants ("" = all).
func scopeFilter(sc scope) string {
	if m := sc.promMatcher(); m != "" {
		return "{" + m + "}"
	}
	return ""
}

// dataAvailable answers 503 when no data source is configured (tests, misconfiguration).
func (s *Server) dataAvailable(w http.ResponseWriter) bool {
	if s.opt.Data == nil {
		apiError(w, http.StatusServiceUnavailable, "unavailable", "")
		return false
	}
	return true
}

// upstreamError reports a failed engine query; rejected queries are shown to the user.
func (s *Server) upstreamError(w http.ResponseWriter, err error) {
	var qe *upstream.QueryError
	if errors.As(err, &qe) && qe.Status == http.StatusBadRequest {
		apiError(w, http.StatusUnprocessableEntity, "bad_query", qe.Message)
		return
	}
	s.log.Warn("engine query failed", "err", err)
	apiError(w, http.StatusBadGateway, "engine_unavailable", "")
}

// key joins tenant and host for map lookups.
func key(parts ...string) string { return strings.Join(parts, "\x00") }
