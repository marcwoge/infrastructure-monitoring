// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package firmware

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultNVDURL is the NVD CVE API 2.0 (can be replaced by a mirror that answers the same requests).
const DefaultNVDURL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

// NVD rate limits: 5 requests in 30 s without an API key, 50 with one. Ironwatch waits a little longer than that.
const (
	intervalNoKey = 7 * time.Second
	intervalKey   = 1 * time.Second
	pageSize      = 2000
	maxPages      = 20
)

// Product is the NVD data of one product, reduced to what matching needs.
type Product struct {
	CPE  string `json:"cpe"`
	CVEs []CVE  `json:"cves"`
}

// CVE is one vulnerability of a product with the affected versions.
type CVE struct {
	ID        string  `json:"id"`
	Severity  string  `json:"severity"` // critical, high, medium, low, pending (no score yet)
	Score     float64 `json:"score"`
	Published string  `json:"published,omitempty"` // YYYY-MM-DD
	Title     string  `json:"title,omitempty"`     // start of the English description
	Ranges    []Range `json:"ranges"`
}

// Range is one cpeMatch entry: an exact version (Version, Update) or a range ("*" with bounds).
type Range struct {
	Version   string `json:"v,omitempty"` // "*" = range, "-" = not applicable
	Update    string `json:"u,omitempty"`
	StartIncl string `json:"si,omitempty"`
	StartExcl string `json:"se,omitempty"`
	EndIncl   string `json:"ei,omitempty"`
	EndExcl   string `json:"ee,omitempty"`
}

// NVD downloads product data from the NVD CVE API. Only the product name (cpe:2.3:part:vendor:product) is sent,
// never versions or device names.
type NVD struct {
	URL    string
	APIKey string
	HTTP   *http.Client

	mu   sync.Mutex
	last time.Time
	// wait is replaced in tests
	wait func(ctx context.Context, d time.Duration) error
}

// NewNVD creates a client for the public NVD API.
func NewNVD() *NVD {
	return &NVD{URL: DefaultNVDURL, HTTP: &http.Client{Timeout: 2 * time.Minute}}
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// throttle waits until the next request is allowed.
func (n *NVD) throttle(ctx context.Context) error {
	interval := intervalNoKey
	if n.APIKey != "" {
		interval = intervalKey
	}
	n.mu.Lock()
	next := n.last.Add(interval)
	now := time.Now()
	if next.Before(now) {
		next = now
	}
	n.last = next
	n.mu.Unlock()
	wait := n.wait
	if wait == nil {
		wait = sleep
	}
	return wait(ctx, time.Until(next))
}

// Fetch downloads all CVEs of a product (all pages).
func (n *NVD) Fetch(ctx context.Context, cpe string) (*Product, error) {
	p := &Product{CPE: cpe, CVEs: []CVE{}}
	for page, start := 0, 0; ; page++ {
		if page == maxPages {
			return nil, fmt.Errorf("NVD: more than %d results for %s", maxPages*pageSize, cpe)
		}
		if err := n.throttle(ctx); err != nil {
			return nil, err
		}
		cves, total, err := n.page(ctx, cpe, start)
		if err != nil {
			return nil, err
		}
		p.CVEs = append(p.CVEs, cves...)
		start += pageSize
		if start >= total {
			return p, nil
		}
	}
}

func (n *NVD) page(ctx context.Context, cpe string, start int) ([]CVE, int, error) {
	q := url.Values{}
	q.Set("virtualMatchString", cpe)
	q.Set("resultsPerPage", strconv.Itoa(pageSize))
	q.Set("startIndex", strconv.Itoa(start))
	// noRejected is a flag without value
	u := strings.TrimRight(n.URL, "?") + "?" + q.Encode() + "&noRejected"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", "Ironwatch")
	if n.APIKey != "" {
		req.Header.Set("apiKey", n.APIKey)
	}
	resp, err := n.HTTP.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // the URL is known, and the API key is not in it
		}
		return nil, 0, fmt.Errorf("NVD: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		return nil, 0, fmt.Errorf("NVD: HTTP %d", resp.StatusCode)
	}
	return ParseCVEs(io.LimitReader(resp.Body, 256<<20), cpe)
}

// nvdDoc is the part of an NVD CVE API 2.0 answer that matching needs.
type nvdDoc struct {
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE struct {
			ID           string `json:"id"`
			Published    string `json:"published"`
			Descriptions []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			Metrics        map[string][]nvdMetric `json:"metrics"`
			Configurations []struct {
				Nodes []struct {
					Negate   bool `json:"negate"`
					CPEMatch []struct {
						Vulnerable bool   `json:"vulnerable"`
						Criteria   string `json:"criteria"`
						StartIncl  string `json:"versionStartIncluding"`
						StartExcl  string `json:"versionStartExcluding"`
						EndIncl    string `json:"versionEndIncluding"`
						EndExcl    string `json:"versionEndExcluding"`
					} `json:"cpeMatch"`
				} `json:"nodes"`
			} `json:"configurations"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

type nvdMetric struct {
	Type     string `json:"type"`
	CVSSData *struct {
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
	} `json:"cvssData"`
	BaseSeverity string `json:"baseSeverity"` // CVSS v2
}

// metricOrder: the newest CVSS version wins.
var metricOrder = []string{"cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"}

// ParseCVEs reads one page of the NVD CVE API and keeps the cpeMatch entries of the product cpe.
func ParseCVEs(r io.Reader, cpe string) ([]CVE, int, error) {
	var doc nvdDoc
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return nil, 0, fmt.Errorf("NVD: %w", err)
	}
	prefix := strings.ToLower(cpe) + ":"
	out := []CVE{}
	for _, v := range doc.Vulnerabilities {
		c := CVE{ID: v.CVE.ID, Severity: "pending"}
		if len(v.CVE.Published) >= 10 {
			c.Published = v.CVE.Published[:10]
		}
		for _, d := range v.CVE.Descriptions {
			if d.Lang == "en" {
				c.Title = d.Value
				if len(c.Title) > 300 {
					c.Title = c.Title[:300] + "…"
				}
				break
			}
		}
	metrics:
		for _, name := range metricOrder {
			// the NVD's own score (Primary) before those of other CNAs
			for _, want := range []string{"Primary", ""} {
				for _, m := range v.CVE.Metrics[name] {
					if m.CVSSData == nil || (want != "" && m.Type != want) {
						continue
					}
					c.Score = m.CVSSData.BaseScore
					sev := m.CVSSData.BaseSeverity
					if sev == "" {
						sev = m.BaseSeverity
					}
					if sev = strings.ToLower(sev); sev == "critical" || sev == "high" || sev == "medium" || sev == "low" {
						c.Severity = sev
					} else {
						c.Severity = severityOf(c.Score)
					}
					break metrics
				}
			}
		}
		seen := map[Range]bool{}
		for _, cfg := range v.CVE.Configurations {
			for _, node := range cfg.Nodes {
				if node.Negate {
					continue
				}
				for _, m := range node.CPEMatch {
					if !m.Vulnerable || !strings.HasPrefix(strings.ToLower(m.Criteria), prefix) {
						continue
					}
					f := splitCPE(m.Criteria)
					if len(f) < 7 {
						continue
					}
					rg := Range{Version: f[5], Update: f[6], StartIncl: m.StartIncl, StartExcl: m.StartExcl, EndIncl: m.EndIncl, EndExcl: m.EndExcl}
					if rg.Update == "*" || rg.Update == "-" {
						rg.Update = ""
					}
					if !seen[rg] {
						seen[rg] = true
						c.Ranges = append(c.Ranges, rg)
					}
				}
			}
		}
		if len(c.Ranges) > 0 {
			out = append(out, c)
		}
	}
	return out, doc.TotalResults, nil
}

func severityOf(score float64) string {
	switch {
	case score >= 9:
		return "critical"
	case score >= 7:
		return "high"
	case score >= 4:
		return "medium"
	case score > 0:
		return "low"
	}
	return "pending"
}

// splitCPE splits a CPE 2.3 formatted string at the colons that are not escaped.
func splitCPE(s string) []string {
	var out []string
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\' && i+1 < len(s):
			b.WriteByte(s[i])
			b.WriteByte(s[i+1])
			i++
		case s[i] == ':':
			out = append(out, b.String())
			b.Reset()
		default:
			b.WriteByte(s[i])
		}
	}
	return append(out, b.String())
}

// unescape removes the CPE escapes from a version (7.57\-1 → 7.57-1).
func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// Encode compresses product data for the cache.
func (p *Product) Encode() ([]byte, error) {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	if err := json.NewEncoder(zw).Encode(p); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// DecodeProduct reads cached product data.
func DecodeProduct(data []byte) (*Product, error) {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	var p Product
	if err := json.NewDecoder(io.LimitReader(zr, 512<<20)).Decode(&p); err != nil {
		return nil, err
	}
	return &p, nil
}
