// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

// Package threatintel keeps public data sets that tell which vulnerabilities matter and what can be done:
//   - CISA KEV (Known Exploited Vulnerabilities): CVEs that are exploited in the wild
//   - FIRST EPSS: the probability that a CVE will be exploited in the next 30 days
//   - Debian security tracker: whether Debian already ships a fix for a CVE in a release
//   - endoflife.date: until when operating systems and software releases get security updates
//
// All are downloaded as complete files, so nobody learns which CVEs exist in the monitored systems.
package threatintel

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Default sources (can be replaced by mirrors for networks without internet access).
const (
	DefaultKEVURL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	DefaultEPSSURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
)

// Info is what is known about one CVE.
type Info struct {
	KEV        bool    `json:"kev"`
	KEVAdded   string  `json:"kevAdded,omitempty"`   // date CISA added it, YYYY-MM-DD
	KEVDue     string  `json:"kevDue,omitempty"`     // remediation due date for US federal agencies
	Ransomware bool    `json:"ransomware,omitempty"` // known use in ransomware campaigns
	KEVName    string  `json:"kevName,omitempty"`    // vulnerability name in the catalogue
	EPSS       float64 `json:"epss"`                 // probability 0–1 (0 = unknown)
	Percentile float64 `json:"epssPercentile"`       // 0–1
	EPSSScored bool    `json:"epssScored,omitempty"` // EPSS has a score for this CVE
}

type kevEntry struct {
	added, due, name string
	ransomware       bool
}

// Status describes the loaded data.
type Status struct {
	Enabled     bool      `json:"enabled"`
	KEVCount    int       `json:"kevCount"`
	KEVDate     string    `json:"kevDate,omitempty"`  // catalogue release
	EPSSCount   int       `json:"epssCount"`          // scores kept (only CVEs seen in the systems)
	EPSSDate    string    `json:"epssDate,omitempty"` // score date
	DebianCount int       `json:"debianCount"`        // CVEs with Debian tracker data (only CVEs seen in the systems)
	EOLCount    int       `json:"eolCount"`           // products with lifecycle data (endoflife.date)
	EOLDate     string    `json:"eolDate,omitempty"`  // lifecycle data date
	UpdatedAt   time.Time `json:"updatedAt,omitzero"`
	Error       string    `json:"error,omitempty"`
	ErrorSince  time.Time `json:"errorSince,omitzero"`
}

// Store holds the data in memory and refreshes it.
type Store struct {
	KEVURL, EPSSURL, DebianURL, EOLURL string
	HTTP                               *http.Client

	mu     sync.RWMutex
	kev    map[string]kevEntry
	epss   map[string][2]float64
	debian map[string][]debSource
	eol    map[string]eolProduct
	status Status
}

// New creates an empty store with the default sources.
func New() *Store {
	return &Store{KEVURL: DefaultKEVURL, EPSSURL: DefaultEPSSURL, DebianURL: DefaultDebianURL, EOLURL: DefaultEOLURL, HTTP: &http.Client{Timeout: 2 * time.Minute}}
}

// Lookup returns what is known about a CVE (zero value if nothing).
func (s *Store) Lookup(cve string) Info {
	if s == nil {
		return Info{}
	}
	cve = strings.ToUpper(strings.TrimSpace(cve))
	s.mu.RLock()
	defer s.mu.RUnlock()
	var in Info
	if k, ok := s.kev[cve]; ok {
		in.KEV, in.KEVAdded, in.KEVDue, in.Ransomware, in.KEVName = true, k.added, k.due, k.ransomware, k.name
	}
	if e, ok := s.epss[cve]; ok {
		in.EPSS, in.Percentile, in.EPSSScored = e[0], e[1], true
	}
	return in
}

// Exploited returns the CVEs of the list that are in the KEV catalogue.
func (s *Store) Exploited(cves []string) []string {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []string
	for _, c := range cves {
		if _, ok := s.kev[strings.ToUpper(c)]; ok {
			out = append(out, c)
		}
	}
	return out
}

// Status reports the loaded data.
func (s *Store) Status() Status {
	if s == nil {
		return Status{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.status
}

// SetEnabled records whether the feature is switched on (data is kept, but Refresh does nothing when off).
func (s *Store) SetEnabled(on bool) {
	s.mu.Lock()
	s.status.Enabled = on
	s.mu.Unlock()
}

// Refresh downloads all data sets. EPSS scores and Debian tracker data are kept only for the CVEs in `cves` (the
// whole data sets have several hundred thousand entries); nil keeps all. A source that fails keeps its old data.
func (s *Store) Refresh(ctx context.Context, cves []string) error {
	kev, kevDate, kerr := s.loadKEV(ctx)
	var want map[string]bool
	if cves != nil {
		want = make(map[string]bool, len(cves))
		for _, c := range cves {
			want[strings.ToUpper(c)] = true
		}
	}
	epss, epssDate, eerr := s.loadEPSS(ctx, want)
	var (
		deb  map[string][]debSource
		derr error
	)
	if s.DebianURL != "" {
		deb, derr = s.loadDebian(ctx, want)
	}
	var (
		eol     map[string]eolProduct
		eolDate string
		lerr    error
	)
	if s.EOLURL != "" {
		eol, eolDate, lerr = s.loadEOL(ctx)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if kerr == nil {
		s.kev, s.status.KEVCount, s.status.KEVDate = kev, len(kev), kevDate
	}
	if eerr == nil {
		s.epss, s.status.EPSSCount, s.status.EPSSDate = epss, len(epss), epssDate
	}
	if derr == nil && deb != nil {
		s.debian, s.status.DebianCount = deb, len(deb)
	}
	if lerr == nil && eol != nil {
		s.eol, s.status.EOLCount, s.status.EOLDate = eol, len(eol), eolDate
	}
	if err := errors.Join(kerr, eerr, derr, lerr); err != nil {
		if s.status.Error == "" {
			s.status.ErrorSince = time.Now()
		}
		s.status.Error = err.Error()
		return err
	}
	s.status.Error, s.status.ErrorSince, s.status.UpdatedAt = "", time.Time{}, time.Now()
	return nil
}

func (s *Store) get(ctx context.Context, url string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Ironwatch")
	resp, err := s.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return resp.Body, nil
}

func (s *Store) loadKEV(ctx context.Context) (map[string]kevEntry, string, error) {
	body, err := s.get(ctx, s.KEVURL)
	if err != nil {
		return nil, "", fmt.Errorf("KEV: %w", err)
	}
	defer body.Close()
	var doc struct {
		DateReleased    string `json:"dateReleased"`
		Vulnerabilities []struct {
			CVE        string `json:"cveID"`
			Added      string `json:"dateAdded"`
			Due        string `json:"dueDate"`
			Name       string `json:"vulnerabilityName"`
			Ransomware string `json:"knownRansomwareCampaignUse"`
		} `json:"vulnerabilities"`
	}
	if err := json.NewDecoder(io.LimitReader(body, 64<<20)).Decode(&doc); err != nil {
		return nil, "", fmt.Errorf("KEV: %w", err)
	}
	if len(doc.Vulnerabilities) == 0 {
		return nil, "", errors.New("KEV: empty catalogue")
	}
	out := make(map[string]kevEntry, len(doc.Vulnerabilities))
	for _, v := range doc.Vulnerabilities {
		out[strings.ToUpper(v.CVE)] = kevEntry{added: v.Added, due: v.Due, name: v.Name, ransomware: strings.EqualFold(v.Ransomware, "Known")}
	}
	date := doc.DateReleased
	if len(date) > 10 {
		date = date[:10]
	}
	return out, date, nil
}

// loadEPSS reads the gzipped CSV: "#model_version:…,score_date:…" then "cve,epss,percentile".
func (s *Store) loadEPSS(ctx context.Context, want map[string]bool) (map[string][2]float64, string, error) {
	body, err := s.get(ctx, s.EPSSURL)
	if err != nil {
		return nil, "", fmt.Errorf("EPSS: %w", err)
	}
	defer body.Close()
	gz, err := gzip.NewReader(io.LimitReader(body, 256<<20))
	if err != nil {
		return nil, "", fmt.Errorf("EPSS: %w", err)
	}
	br := bufio.NewReader(gz)
	date := ""
	if first, err := br.Peek(1); err == nil && first[0] == '#' {
		line, _ := br.ReadString('\n')
		if i := strings.Index(line, "score_date:"); i >= 0 {
			date = strings.TrimSpace(line[i+len("score_date:"):])
			if len(date) > 10 {
				date = date[:10]
			}
		}
	}
	r := csv.NewReader(br)
	r.ReuseRecord = true
	r.FieldsPerRecord = -1
	out := map[string][2]float64{}
	header := true
	for {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, "", fmt.Errorf("EPSS: %w", err)
		}
		if header {
			header = false
			if len(rec) < 3 || rec[0] != "cve" {
				return nil, "", fmt.Errorf("EPSS: unexpected header %v", rec)
			}
			continue
		}
		if len(rec) < 3 {
			continue
		}
		cve := strings.ToUpper(rec[0])
		if want != nil && !want[cve] {
			continue
		}
		e, err1 := strconv.ParseFloat(rec[1], 64)
		p, err2 := strconv.ParseFloat(rec[2], 64)
		if err1 == nil && err2 == nil {
			out[cve] = [2]float64{e, p}
		}
	}
	if header {
		return nil, "", errors.New("EPSS: empty file")
	}
	return out, date, nil
}
