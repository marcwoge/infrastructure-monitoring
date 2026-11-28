// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package upstream

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Series is one series of a range query result.
type Series struct {
	Labels map[string]string
	Times  []int64 // unix seconds
	Values []float64
}

// QueryFiltered runs an instant query; filter (e.g. `{tenant="a"}`) is applied to
// every series selector via VictoriaMetrics' extra_filters ("" = none).
func (c *Client) QueryFiltered(ctx context.Context, query, filter string) ([]Sample, error) {
	v := url.Values{"query": {query}}
	if filter != "" {
		v.Set("extra_filters[]", filter)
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
	if err := c.getJSON(ctx, c.cfg.VictoriaMetricsURL+"/api/v1/query?"+v.Encode(), &body); err != nil {
		return nil, fmt.Errorf("victoriametrics query: %w", err)
	}
	out := make([]Sample, 0, len(body.Data.Result))
	for _, r := range body.Data.Result {
		if f, ok := parseValue(r.Value[1]); ok {
			out = append(out, Sample{Labels: r.Metric, Value: f})
		}
	}
	return out, nil
}

// QueryRange runs a range query; see QueryFiltered for filter.
func (c *Client) QueryRange(ctx context.Context, query string, start, end time.Time, step time.Duration, filter string) ([]Series, error) {
	v := url.Values{
		"query": {query},
		"start": {strconv.FormatInt(start.Unix(), 10)},
		"end":   {strconv.FormatInt(end.Unix(), 10)},
		"step":  {strconv.FormatInt(int64(step.Seconds()), 10) + "s"},
	}
	if filter != "" {
		v.Set("extra_filters[]", filter)
	}
	var body struct {
		Data struct {
			Result []struct {
				Metric map[string]string `json:"metric"`
				Values [][2]any          `json:"values"`
			} `json:"result"`
		} `json:"data"`
	}
	if err := c.getJSON(ctx, c.cfg.VictoriaMetricsURL+"/api/v1/query_range?"+v.Encode(), &body); err != nil {
		return nil, fmt.Errorf("victoriametrics query_range: %w", err)
	}
	out := make([]Series, 0, len(body.Data.Result))
	for _, r := range body.Data.Result {
		s := Series{Labels: r.Metric}
		for _, p := range r.Values {
			ts, ok1 := p[0].(float64)
			f, ok2 := parseValue(p[1])
			if ok1 && ok2 {
				s.Times = append(s.Times, int64(ts))
				s.Values = append(s.Values, f)
			}
		}
		out = append(out, s)
	}
	return out, nil
}

// LogEntry is one log record from VictoriaLogs (all fields as strings).
type LogEntry map[string]string

// MsgFields is the _msg_field ingestion parameter: VictoriaLogs unpacks log lines that are JSON objects
// into fields and takes the message from the first of these that is set (Caddy and Go's slog write
// "msg", OpenSearch Dashboards and the Windows event log "message"). Without it such entries are stored
// with a placeholder message.
const MsgFields = "msg,message,log"

// placeholder VictoriaLogs stores as _msg when an entry had no message field (see MsgFields)
const missingMsg = "missing _msg field"

// withMessage shows entries stored before MsgFields was set with their real message.
func withMessage(e LogEntry) LogEntry {
	if !strings.HasPrefix(e["_msg"], missingMsg) {
		return e
	}
	for _, f := range strings.Split(MsgFields, ",") {
		if v := e[f]; v != "" {
			e["_msg"] = v
			return e
		}
	}
	return e
}

// Logs runs a LogsQL query and returns at most limit entries.
func (c *Client) Logs(ctx context.Context, query string, start, end time.Time, limit int) ([]LogEntry, error) {
	v := url.Values{"query": {query}, "limit": {strconv.Itoa(limit)}}
	setRange(v, start, end)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.VictoriaLogsURL+"/select/logsql/query", strings.NewReader(v.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.logs().Do(req)
	if err != nil {
		return nil, err
	}
	defer drain(resp)
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, &QueryError{Status: resp.StatusCode, Message: strings.TrimSpace(string(msg))}
	}
	out := []LogEntry{}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var e LogEntry
		if err := json.Unmarshal(line, &e); err == nil {
			out = append(out, withMessage(e))
		}
	}
	return out, sc.Err()
}

// HitsSeries is the number of matching logs per time bucket for one field value.
type HitsSeries struct {
	Fields     map[string]string `json:"fields"`
	Timestamps []time.Time       `json:"timestamps"`
	Values     []int64           `json:"values"`
}

// LogHits counts matching logs per step, grouped by field ("" = no grouping).
func (c *Client) LogHits(ctx context.Context, query string, start, end time.Time, step time.Duration, field string) ([]HitsSeries, error) {
	v := url.Values{"query": {query}, "step": {strconv.FormatInt(int64(step.Seconds()), 10) + "s"}}
	setRange(v, start, end)
	if field != "" {
		v.Set("field", field)
	}
	var body struct {
		Hits []HitsSeries `json:"hits"`
	}
	if err := c.postForm(ctx, c.cfg.VictoriaLogsURL+"/select/logsql/hits", v, &body); err != nil {
		return nil, err
	}
	return body.Hits, nil
}

// FieldValue is one distinct value of a log field with its number of hits.
type FieldValue struct {
	Value string `json:"value"`
	Hits  int64  `json:"hits"`
}

// LogFieldValues returns the most frequent values of field among matching logs.
func (c *Client) LogFieldValues(ctx context.Context, query, field string, start, end time.Time, limit int) ([]FieldValue, error) {
	v := url.Values{"query": {query}, "field": {field}, "limit": {strconv.Itoa(limit)}}
	setRange(v, start, end)
	var body struct {
		Values []FieldValue `json:"values"`
	}
	if err := c.postForm(ctx, c.cfg.VictoriaLogsURL+"/select/logsql/field_values", v, &body); err != nil {
		return nil, err
	}
	return body.Values, nil
}

// QueryError is a rejected query (e.g. LogsQL syntax error); Message is safe to show.
type QueryError struct {
	Status  int
	Message string
}

func (e *QueryError) Error() string { return fmt.Sprintf("HTTP %d: %s", e.Status, e.Message) }

func setRange(v url.Values, start, end time.Time) {
	if !start.IsZero() {
		v.Set("start", start.UTC().Format(time.RFC3339Nano))
	}
	if !end.IsZero() {
		v.Set("end", end.UTC().Format(time.RFC3339Nano))
	}
}

// logs uses a longer timeout: full-text searches over large ranges can take a while.
func (c *Client) logs() *http.Client {
	return &http.Client{Timeout: 30 * time.Second, Transport: c.http.Transport}
}

func (c *Client) postForm(ctx context.Context, u string, v url.Values, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader(v.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.logs().Do(req)
	if err != nil {
		return err
	}
	defer drain(resp)
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return &QueryError{Status: resp.StatusCode, Message: strings.TrimSpace(string(msg))}
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func (c *Client) getJSON(ctx context.Context, u string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	resp, err := c.logs().Do(req)
	if err != nil {
		return err
	}
	defer drain(resp)
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return &QueryError{Status: resp.StatusCode, Message: strings.TrimSpace(string(msg))}
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func parseValue(v any) (float64, bool) {
	s, ok := v.(string)
	if !ok {
		return 0, false
	}
	f, err := strconv.ParseFloat(s, 64)
	// NaN/Inf cannot be encoded as JSON and mean "no value" here
	return f, err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
}
