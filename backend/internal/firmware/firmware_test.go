// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package firmware

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"ironwatch/internal/store"
)

func TestCompare(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
		ok   bool
	}{
		{"7.57", "07.57", 0, true},
		{"7.10", "7.9", 1, true},
		{"7.2", "7.2.0", 0, true},
		{"7.2.1-69057-5", "7.2.1-69057", 1, true},
		{"7.2.1-69057-5", "7.2.1-69057-6", -1, true},
		{"13.0-U6.1", "13.0", 1, true},
		{"13.0-U6.1", "13.0-U5", 1, true},
		{"24.7.5_3", "24.7.5", 1, true},
		{"4.40.00.00", "4.40.10.00", -1, true},
		{"2.0rc1", "2.0", -1, true},
		{"2.0rc1", "2.0beta2", 1, true},
		{"2.0.1", "2.0rc1", 1, true},
		{"2.7.2-RELEASE", "2.7.2", 0, true},
		{"v2.72", "2.72", 0, true},
		{"1.0a", "1.0.1", 0, false}, // a letter against a number: not decidable (pre-release or patch level?)
		{"1.0x", "1.0.1", 0, false},
		{"2.4.4-p3", "2.4.4", 1, true},        // pfSense patch level
		{"1.0-foo", "1.0-bar", 0, false},      // unknown words
		{"cdi340m", "7.22_cdi382o", 0, false}, // not a version
	} {
		got, ok := Compare(c.a, c.b)
		if ok != c.ok || (ok && got != c.want) {
			t.Errorf("Compare(%q, %q) = %d, %v; want %d, %v", c.a, c.b, got, ok, c.want, c.ok)
		}
		if ok {
			if back, _ := Compare(c.b, c.a); back != -got {
				t.Errorf("Compare(%q, %q) = %d, not the opposite of %d", c.b, c.a, back, got)
			}
		}
	}
}

func TestResolve(t *testing.T) {
	m := Builtin()
	for _, c := range []struct {
		ext  string
		it   store.InventoryItem
		cpe  string
		ver  string
		rule string
	}{
		{"avm-fritzbox", store.InventoryItem{Kind: "os", Product: "FRITZ!OS", Version: "154.07.57"}, `cpe:2.3:o:avm:fritz\!os`, "07.57", "AVM FRITZ!OS"},
		{"avm-fritzbox", store.InventoryItem{Kind: "os", Version: "7.58-108342"}, `cpe:2.3:o:avm:fritz\!os`, "7.58", "AVM FRITZ!OS"},
		{"synology-dsm", store.InventoryItem{Kind: "os", Version: "DSM 7.2.1-69057 Update 5"}, "cpe:2.3:o:synology:diskstation_manager", "7.2.1-69057-5", "Synology DSM"},
		{"synology-dsm", store.InventoryItem{Kind: "os", Version: "DSM 7.2.2-72806"}, "cpe:2.3:o:synology:diskstation_manager", "7.2.2-72806", "Synology DSM"},
		{"pfsense", store.InventoryItem{Kind: "os", Version: "pfSense fw.example.org 2.7.2-RELEASE FreeBSD 14.0-CURRENT amd64"}, "cpe:2.3:a:netgate:pfsense", "2.7.2", "pfSense CE"},
		{"pfsense", store.InventoryItem{Kind: "os", Version: "pfSense fw.example.org 24.03-RELEASE FreeBSD 15.0-CURRENT amd64"}, "cpe:2.3:a:netgate:pfsense_plus", "24.03", "pfSense Plus"},
		// as the package stores it (versionPattern): the patch level is kept, so a patched system is newer than 2.4.4
		{"pfsense", store.InventoryItem{Kind: "os", Version: "2.4.4-RELEASE-p3"}, "cpe:2.3:a:netgate:pfsense", "2.4.4-p3", "pfSense CE"},
		{"pfsense", store.InventoryItem{Kind: "os", Version: "24.03-RELEASE-p1"}, "cpe:2.3:a:netgate:pfsense_plus", "24.03-p1", "pfSense Plus"},
		{"redfish-bmc", store.InventoryItem{Kind: "bmc", Model: "14G Monolithic", Version: "7.00.00.171"}, "cpe:2.3:o:dell:idrac9_firmware", "7.00.00.171", "Dell iDRAC9"},
		{"redfish-bmc", store.InventoryItem{Kind: "bmc", Model: "iLO 5", Version: "iLO 5 v2.72"}, "cpe:2.3:o:hpe:integrated_lights-out_5_firmware", "2.72", "HPE iLO 5"},
		{"truenas", store.InventoryItem{Kind: "os", Version: "TrueNAS-13.0-U6.1"}, "cpe:2.3:o:ixsystems:truenas_firmware", "13.0-U6.1", "TrueNAS CORE"},
		// TrueNAS SCALE has no NVD product
		{"truenas", store.InventoryItem{Kind: "os", Version: "TrueNAS-SCALE-24.04.2"}, "", "", ""},
		{"redfish-bmc", store.InventoryItem{Kind: "bios", Model: "PowerEdge R650", Version: "1.13.2"}, "", "", ""},
		{"apc-ups", store.InventoryItem{Vendor: "APC", Version: "UPS 09.3 (ID18)"}, "", "", ""},
		// the package names the product: its CPE wins, the version is used as reported
		{"custom", store.InventoryItem{Version: "2.1.0", CPE: "cpe:2.3:o:example:switch_firmware"}, "cpe:2.3:o:example:switch_firmware", "2.1.0", ""},
	} {
		r := m.Resolve(c.ext, c.it)
		gotCPE := ""
		if len(r.CPEs) > 0 {
			gotCPE = r.CPEs[0]
		}
		if gotCPE != c.cpe || r.Version != c.ver || r.Rule != c.rule {
			t.Errorf("%s %q: got %q %q %q, want %q %q %q", c.ext, c.it.Version, gotCPE, r.Version, r.Rule, c.cpe, c.ver, c.rule)
		}
	}
}

func TestParseMappingRejects(t *testing.T) {
	for _, bad := range []string{
		"rules: [{name: x, match: {extension: a}, cpes: ['cpe:2.3:o:a:b:1.0']}]",                        // CPE with version
		"rules: [{name: x, match: {serial: a}, cpes: ['cpe:2.3:o:a:b']}]",                               // unknown field
		"rules: [{name: x, match: {extension: a}, version: {pattern: '\\d'}, cpes: ['cpe:2.3:o:a:b']}]", // no group v
		"rules: [{name: x, cpes: ['cpe:2.3:o:a:b']}]",                                                   // no match
	} {
		if _, err := ParseMapping([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func load(t *testing.T, file, cpe string) *Product {
	t.Helper()
	f, err := os.Open("testdata/" + file)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	cves, total, _, err := ParseCVEs(f, cpe)
	if err != nil {
		t.Fatal(err)
	}
	return &Product{CPE: cpe, CVEs: cves, Known: total > 0}
}

const idrac9 = "cpe:2.3:o:dell:idrac9_firmware"

func TestParseCVEs(t *testing.T) {
	p := load(t, "nvd-idrac9.json", idrac9)
	if len(p.CVEs) != 6 {
		t.Fatalf("%d CVEs, want 6", len(p.CVEs))
	}
	byID := map[string]CVE{}
	for _, c := range p.CVEs {
		byID[c.ID] = c
	}
	c := byID["CVE-2019-3706"]
	if len(c.Ranges) != 3 || c.Ranges[0].Version != "3.20.21.20" || c.Severity == "" || c.Score == 0 || c.Published == "" || c.Title == "" {
		t.Errorf("CVE-2019-3706 = %+v", c)
	}
	// the FRITZ!OS entry: the hardware model in the AND node is not vulnerable itself and not kept
	f := load(t, "nvd-fritzos.json", `cpe:2.3:o:avm:fritz\!os`)
	if len(f.CVEs) != 1 || len(f.CVEs[0].Ranges) != 2 || f.CVEs[0].Ranges[0].Version != "6.80" || f.CVEs[0].Severity != "low" {
		t.Errorf("FRITZ!OS = %+v", f.CVEs)
	}
	// Proxmox VE: entries of other products in the same CVE are left out; "-" entries say nothing about versions
	pv := load(t, "nvd-proxmox-ve.json", "cpe:2.3:a:proxmox:virtual_environment")
	for _, c := range pv.CVEs {
		for _, r := range c.Ranges {
			if r.EndExcl == "4.1-3" {
				t.Errorf("%s: range of pve_http_server kept", c.ID)
			}
		}
	}
}

func cveIDs(v []store.FirmwareVuln) map[string]string {
	out := map[string]string{}
	for _, x := range v {
		out[x.CVE] = x.Fixed
	}
	return out
}

func TestAssess(t *testing.T) {
	products := map[string]*Product{idrac9: load(t, "nvd-idrac9.json", idrac9)}
	res := func(v string) Resolution { return Resolution{CPEs: []string{idrac9}, Version: v} }

	a := Assess(res("4.40.00.00"), products, true)
	got := cveIDs(a.Vulns)
	want := map[string]string{"CVE-2020-26198": "", "CVE-2021-21538": "4.40.10.00", "CVE-2022-34435": "6.00.30.00"}
	if a.Status != store.FirmwareAssessed || len(got) != len(want) || a.Incomplete {
		t.Fatalf("4.40.00.00: %+v", a)
	}
	for id, fixed := range want {
		if f, ok := got[id]; !ok || f != fixed {
			t.Errorf("4.40.00.00: %s fixed %q (found %v), want %q", id, f, ok, fixed)
		}
	}
	a = Assess(res("7.10.70.00"), products, true)
	if got := cveIDs(a.Vulns); len(got) != 1 || got["CVE-2025-22397"] != "7.20.10.50" {
		t.Errorf("7.10.70.00: %v", got)
	}
	// a current version: assessed, nothing found – that is a statement only because everything was comparable
	a = Assess(res("7.20.10.50"), products, true)
	if a.Status != store.FirmwareAssessed || len(a.Vulns) != 0 || a.Incomplete {
		t.Errorf("7.20.10.50: %+v", a)
	}

	// never "no vulnerabilities" without data or without a comparable version
	if a := Assess(Resolution{}, products, true); a.Status != store.FirmwareNoCPE {
		t.Errorf("no CPE: %s", a.Status)
	}
	if a := Assess(res("CDI3A4E"), products, true); a.Status != store.FirmwareUnparsed {
		t.Errorf("unparsable: %s", a.Status)
	}
	if a := Assess(res("4.40.00.00"), map[string]*Product{}, true); a.Status != store.FirmwareUnavailable {
		t.Errorf("no data: %s", a.Status)
	}
	if a := Assess(res("4.40.00.00"), products, false); a.Status != store.FirmwareDisabled {
		t.Errorf("disabled: %s", a.Status)
	}
	// a range that cannot be compared marks the result incomplete
	odd := map[string]*Product{idrac9: {CPE: idrac9, Known: true, CVEs: []CVE{{ID: "CVE-1", Severity: "high", Ranges: []Range{{Version: "*", EndExcl: "x7"}}}}}}
	if a := Assess(res("4.40.00.00"), odd, true); a.Status != store.FirmwareAssessed || !a.Incomplete || len(a.Vulns) != 0 {
		t.Errorf("odd range: %+v", a)
	}
}

func TestAffectedBounds(t *testing.T) {
	for _, c := range []struct {
		r   Range
		v   string
		hit bool
	}{
		{Range{Version: "*", StartIncl: "1.0", EndIncl: "2.0"}, "2.0", true},
		{Range{Version: "*", StartExcl: "1.0", EndExcl: "2.0"}, "1.0", false},
		{Range{Version: "*"}, "9.9", true},  // all versions
		{Range{Version: "-"}, "9.9", false}, // not applicable
		{Range{Version: "13.0", Update: "u5"}, "13.0-U5", true},
		{Range{Version: `7.57\-1`}, "7.57-1", true},
		// a bound that rules out the version decides even if another bound is not comparable
		{Range{Version: "*", StartIncl: "foo", EndExcl: "1.0"}, "2.0", false},
	} {
		m := Affected([]Range{c.r}, Resolution{Version: c.v})
		if m.Hit != c.hit || !m.OK {
			t.Errorf("%+v %q: %+v, want hit %v", c.r, c.v, m, c.hit)
		}
	}
}

// nvdServer serves the recorded answers by product and counts the requests.
type nvdServer struct {
	mu       sync.Mutex
	requests []*http.Request
	fail     bool
}

func (n *nvdServer) handler(t *testing.T) http.HandlerFunc {
	files := map[string]string{idrac9: "nvd-idrac9.json", `cpe:2.3:o:avm:fritz\!os`: "nvd-fritzos.json"}
	return func(w http.ResponseWriter, r *http.Request) {
		n.mu.Lock()
		n.requests = append(n.requests, r)
		fail := n.fail
		n.mu.Unlock()
		if fail {
			http.Error(w, "rate limited", http.StatusForbidden)
			return
		}
		f, ok := files[r.URL.Query().Get("virtualMatchString")]
		if !ok {
			_, _ = io.WriteString(w, `{"totalResults":0,"vulnerabilities":[]}`)
			return
		}
		b, err := os.ReadFile("testdata/" + f)
		if err != nil {
			t.Error(err)
		}
		_, _ = w.Write(b)
	}
}

func testNVD(url string) *NVD {
	return &NVD{URL: url, HTTP: http.DefaultClient, wait: func(context.Context, time.Duration) error { return nil }}
}

func TestFetchRequest(t *testing.T) {
	srv := &nvdServer{}
	ts := httptest.NewServer(srv.handler(t))
	defer ts.Close()
	n := testNVD(ts.URL)
	n.APIKey = "test-key"
	p, err := n.Fetch(context.Background(), `cpe:2.3:o:avm:fritz\!os`)
	if err != nil || len(p.CVEs) != 1 {
		t.Fatalf("%v %+v", err, p)
	}
	r := srv.requests[0]
	q := r.URL.Query()
	if q.Get("virtualMatchString") != `cpe:2.3:o:avm:fritz\!os` || !strings.Contains(r.URL.RawQuery, "noRejected") || r.Header.Get("apiKey") != "test-key" {
		t.Errorf("request %s, apiKey %q", r.URL, r.Header.Get("apiKey"))
	}
	// only the product leaves Ironwatch: no version in the request
	if strings.Count(q.Get("virtualMatchString"), ":") != 4 {
		t.Errorf("product name with more than vendor and product: %s", q.Get("virtualMatchString"))
	}
}

func TestFetchPages(t *testing.T) {
	var starts []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := r.URL.Query().Get("startIndex")
		starts = append(starts, start)
		id := "CVE-2026-0001"
		if start != "0" {
			id = "CVE-2026-0002"
		}
		_, _ = io.WriteString(w, `{"totalResults":2,"vulnerabilities":[{"cve":{"id":"`+id+`","configurations":[{"nodes":[{"cpeMatch":[
			{"vulnerable":true,"criteria":"cpe:2.3:o:example:fw:*:*:*:*:*:*:*:*","versionEndExcluding":"2.0"}]}]}]}}]}`)
	}))
	defer ts.Close()
	waits := 0
	n := testNVD(ts.URL)
	n.wait = func(context.Context, time.Duration) error { waits++; return nil }
	p, err := n.Fetch(context.Background(), "cpe:2.3:o:example:fw")
	// the NVD returned one row per page: the next page starts after it, not after the page size
	if err != nil || len(p.CVEs) != 2 || strings.Join(starts, ",") != "0,1" || waits != 2 || !p.Known {
		t.Fatalf("%v, %d CVEs, starts %v, waits %d", err, len(p.CVEs), starts, waits)
	}
	if p.CVEs[0].Severity != "pending" {
		t.Errorf("CVE without score: severity %q", p.CVEs[0].Severity)
	}
}

func TestThrottle(t *testing.T) {
	var waited []time.Duration
	n := &NVD{wait: func(_ context.Context, d time.Duration) error { waited = append(waited, d); return nil }}
	for range 3 {
		_ = n.throttle(context.Background())
	}
	if waited[0] > time.Second || waited[2] < intervalNoKey {
		t.Errorf("waits without key: %v", waited)
	}
}

// fakeStore keeps the matcher's data in memory.
type fakeStore struct {
	items    []store.InventoryRecord
	saved    map[int64]store.InventoryRecord
	vulns    map[int64][]store.FirmwareVuln
	products map[string]*store.NVDProduct
	purged   bool
}

func newFakeStore(items ...store.InventoryRecord) *fakeStore {
	return &fakeStore{items: items, saved: map[int64]store.InventoryRecord{}, vulns: map[int64][]store.FirmwareVuln{}, products: map[string]*store.NVDProduct{}}
}

func (f *fakeStore) ListInventory(context.Context, store.InventoryQuery) ([]store.InventoryRecord, error) {
	return f.items, nil
}
func (f *fakeStore) PurgeInventory(context.Context, time.Time) (int64, error) {
	f.purged = true
	return 0, nil
}
func (f *fakeStore) SaveFirmwareAssessment(_ context.Context, id int64, version string, a store.FirmwareAssessment, at time.Time) (bool, error) {
	f.saved[id] = store.InventoryRecord{Status: a.Status, MatchedCPE: a.MatchedCPE, MatchVersion: a.MatchVersion, Incomplete: a.Incomplete, Stale: a.Stale}
	f.vulns[id] = a.Vulns
	return true, nil
}
func (f *fakeStore) WantNVDProducts(_ context.Context, cpes []string, _ time.Time) error {
	for _, c := range cpes {
		if f.products[c] == nil {
			f.products[c] = &store.NVDProduct{CPE: c}
		}
	}
	return nil
}
func (f *fakeStore) NVDProducts(context.Context, bool) ([]store.NVDProduct, error) {
	var out []store.NVDProduct
	for _, p := range f.products {
		out = append(out, *p)
	}
	return out, nil
}
func (f *fakeStore) SaveNVDProduct(_ context.Context, cpe string, data []byte, known bool, fetchErr string, at time.Time) error {
	p := f.products[cpe]
	if fetchErr != "" {
		p.Error, p.ErrorAt = fetchErr, &at
		return nil
	}
	p.Data, p.FetchedAt, p.Error, p.ErrorAt, p.Seen = data, &at, "", nil, p.Seen || known
	return nil
}
func (f *fakeStore) PurgeNVDProducts(context.Context, time.Time) error { return nil }

func TestMatcherRun(t *testing.T) {
	srv := &nvdServer{}
	ts := httptest.NewServer(srv.handler(t))
	defer ts.Close()
	st := newFakeStore(
		store.InventoryRecord{ID: 1, Tenant: "acme", Host: "bmc1", Extension: "redfish-bmc",
			InventoryItem: store.InventoryItem{Kind: "bmc", Component: "BMC iDRAC.Embedded.1", Model: "14G Monolithic", Version: "4.40.00.00"}},
		store.InventoryRecord{ID: 2, Tenant: "acme", Host: "ups1", Extension: "apc-ups",
			InventoryItem: store.InventoryItem{Kind: "firmware", Vendor: "APC", Version: "UPS 09.3 (ID18)"}},
		store.InventoryRecord{ID: 3, Tenant: "other", Host: "router", Extension: "avm-fritzbox",
			InventoryItem: store.InventoryItem{Kind: "os", Product: "FRITZ!OS", Version: "154.06.83"}},
		// the NVD knows no CVE for this product name: not assessed rather than "no vulnerabilities"
		store.InventoryRecord{ID: 4, Tenant: "acme", Host: "switch", Extension: "custom",
			InventoryItem: store.InventoryItem{Kind: "firmware", Version: "2.1.0", CPE: "cpe:2.3:o:example:no_such_firmware"}},
		// the model the CVE names: certainly affected
		store.InventoryRecord{ID: 5, Tenant: "other", Host: "router2", Extension: "avm-fritzbox",
			InventoryItem: store.InventoryItem{Kind: "os", Product: "FRITZ!OS", Model: "FRITZ!Box 7490", Version: "154.06.83"}},
	)
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	m := NewMatcher(st, testNVD(ts.URL), slog.New(slog.NewTextHandler(io.Discard, nil)))
	m.now = func() time.Time { return now }
	if err := m.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	// iDRAC9 has two NVD products, FRITZ!OS one, the switch one; the APC UPS none (no request)
	if len(srv.requests) != 4 {
		t.Errorf("%d NVD requests, want 4", len(srv.requests))
	}
	if s := st.saved[1]; s.Status != store.FirmwareAssessed || len(st.vulns[1]) != 3 || !strings.Contains(s.MatchedCPE, idrac9) {
		t.Errorf("iDRAC: %+v %v", s, st.vulns[1])
	}
	if s := st.saved[2]; s.Status != store.FirmwareNoCPE || len(st.vulns[2]) != 0 {
		t.Errorf("APC: %+v", s)
	}
	// CVE-2017-8087 affects FRITZ!OS 6.80/6.83 only on the FRITZ!Box 7490 (AND configuration): without a model it is
	// "possibly affected" (shown, no alert), with that model certain
	if s := st.saved[3]; s.Status != store.FirmwareAssessed || len(st.vulns[3]) != 1 || st.vulns[3][0].CVE != "CVE-2017-8087" || !st.vulns[3][0].Possible {
		t.Errorf("FRITZ!Box without model: %+v %v", s, st.vulns[3])
	}
	if v := st.vulns[5]; len(v) != 1 || v[0].Possible {
		t.Errorf("FRITZ!Box 7490: %v", v)
	}
	if s := st.saved[4]; s.Status != store.FirmwareUnknownProduct || len(st.vulns[4]) != 0 {
		t.Errorf("unknown product: %+v", s)
	}
	if status := m.Status(); status.Products != 4 || status.Loaded != 4 || status.Items != 5 || status.Stale != 0 || !st.purged {
		t.Errorf("status %+v", status)
	}

	// an hour later: the data is fresh, nothing is downloaded again
	now = now.Add(time.Hour)
	if err := m.RunOnce(context.Background()); err != nil || len(srv.requests) != 4 {
		t.Errorf("second run: %v, %d requests", err, len(srv.requests))
	}
	// a day later the NVD fails: the cached data is used, the item stays assessed
	now = now.Add(25 * time.Hour)
	srv.fail = true
	if err := m.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s := st.saved[1]; s.Status != store.FirmwareAssessed || len(st.vulns[1]) != 3 {
		t.Errorf("NVD down with cache: %+v", s)
	}
	n := len(srv.requests)
	// retried only after an hour
	if err := m.RunOnce(context.Background()); err != nil || len(srv.requests) != n {
		t.Errorf("retry within the hour: %v, %d → %d requests", err, n, len(srv.requests))
	}
	if s := st.saved[1]; s.Stale {
		t.Errorf("one day old data marked stale")
	}
	// the NVD keeps failing for days: the findings stay, marked as outdated
	now = now.Add(3 * 24 * time.Hour)
	if err := m.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s := st.saved[1]; s.Status != store.FirmwareAssessed || !s.Stale || m.Status().Stale != 4 {
		t.Errorf("stale data: %+v %+v", s, m.Status())
	}
	n = len(srv.requests)

	// switched off: no requests, every item "disabled" without findings
	m.SetEnabled(false)
	now = now.Add(48 * time.Hour)
	if err := m.RunOnce(context.Background()); err != nil || len(srv.requests) != n {
		t.Errorf("disabled: %v, %d requests", err, len(srv.requests))
	}
	if s := st.saved[1]; s.Status != store.FirmwareDisabled || len(st.vulns[1]) != 0 {
		t.Errorf("disabled: %+v %v", s, st.vulns[1])
	}
}

func TestMatcherNoData(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer ts.Close()
	st := newFakeStore(store.InventoryRecord{ID: 1, Tenant: "acme", Host: "nas", Extension: "synology-dsm",
		InventoryItem: store.InventoryItem{Kind: "os", Version: "DSM 7.2.1-69057 Update 5"}})
	m := NewMatcher(st, testNVD(ts.URL), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := m.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	// the NVD never answered: not assessed, not "no vulnerabilities"
	if s := st.saved[1]; s.Status != store.FirmwareUnavailable || s.MatchVersion != "7.2.1-69057-5" {
		t.Errorf("%+v", s)
	}
	if status := m.Status(); status.Failed != 1 || status.Loaded != 0 {
		t.Errorf("status %+v", status)
	}
}

// AND configurations: the hardware model decides; an unknown or unmapped model is "possibly affected".
func TestHardwareCondition(t *testing.T) {
	doc := `{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2026-0001","configurations":[{"operator":"AND","nodes":[
		{"operator":"OR","cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:o:example:fw:*:*:*:*:*:*:*:*","versionEndExcluding":"2.0"}]},
		{"operator":"OR","cpeMatch":[{"vulnerable":false,"criteria":"cpe:2.3:h:example:switch_24:-:*:*:*:*:*:*:*"},
			{"vulnerable":false,"criteria":"cpe:2.3:h:example:switch_48:-:*:*:*:*:*:*:*"}]}]},
		{"operator":"AND","nodes":[
		{"operator":"OR","cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:o:example:fw:3.0:*:*:*:*:*:*:*"}]},
		{"operator":"OR","cpeMatch":[{"vulnerable":false,"criteria":"cpe:2.3:a:example:addon:-:*:*:*:*:*:*:*"}]}]}]}}]}`
	cves, _, rows, err := ParseCVEs(strings.NewReader(doc), "cpe:2.3:o:example:fw")
	if err != nil || rows != 1 || len(cves) != 1 || len(cves[0].Ranges) != 2 {
		t.Fatalf("%v %d %+v", err, rows, cves)
	}
	if r := cves[0].Ranges[0]; len(r.Hardware) != 2 || r.Hardware[0] != "example:switch_24" || r.Other {
		t.Fatalf("hardware range: %+v", r)
	}
	if r := cves[0].Ranges[1]; !r.Other {
		t.Fatalf("condition on another product: %+v", r)
	}
	for _, c := range []struct {
		model, version string
		hit, possible  bool
	}{
		{"Switch 24", "1.0", true, false},
		{"", "1.0", false, true},           // model unknown
		{"Switch 8", "1.0", false, false},  // a model of the same family not among the named ones: not affected
		{"Router X1", "1.0", false, true},  // a model named otherwise: possibly affected
		{"Switch 24", "2.0", false, false}, // fixed version
		{"Switch 24", "3.0", false, true},  // needs another product that cannot be checked
	} {
		m := Affected(cves[0].Ranges, Resolution{Version: c.version, Model: c.model})
		if m.Hit != c.hit || m.Possible != c.possible {
			t.Errorf("%q %s: %+v", c.model, c.version, m)
		}
	}
}

// An exact version with update "*" covers every update of that version; "-" only the version without update.
func TestUpdateWildcard(t *testing.T) {
	dsm := Builtin().Resolve("synology-dsm", store.InventoryItem{Kind: "os", Version: "DSM 7.2.1-69057 Update 5"})
	if dsm.Version != "7.2.1-69057-5" || dsm.Base != "7.2.1-69057" {
		t.Fatalf("%+v", dsm)
	}
	if m := Affected([]Range{{Version: "7.2.1-69057", Update: "*"}}, dsm); !m.Hit {
		t.Errorf("update *: %+v", m)
	}
	if m := Affected([]Range{{Version: "7.2.1-69057"}}, dsm); m.Hit {
		t.Errorf("no update: %+v", m)
	}
	if m := Affected([]Range{{Version: "7.2.1-69057-5"}}, dsm); !m.Hit {
		t.Errorf("NVD's DSM encoding: %+v", m)
	}
	// an update the version cannot be compared with is reported, not guessed
	if m := Affected([]Range{{Version: "7.2.1-69057", Update: "update_5"}}, dsm); m.OK {
		t.Errorf("odd update compared: %+v", m)
	}
}

// The API key is not sent along when the NVD (or a mirror) redirects to another host.
func TestRedirectDropsKey(t *testing.T) {
	var got []string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Header.Get("apiKey"))
		_, _ = io.WriteString(w, `{"totalResults":0,"vulnerabilities":[]}`)
	}))
	defer other.Close()
	nvd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/?"+r.URL.RawQuery, http.StatusFound)
	}))
	defer nvd.Close()
	n := testNVD(nvd.URL)
	n.APIKey = "secret-key"
	p, err := n.Fetch(context.Background(), "cpe:2.3:o:example:fw")
	if err != nil || p.Known || len(got) != 1 || got[0] != "" {
		t.Fatalf("%v %+v, key at the other host: %q", err, p, got)
	}
}

func TestTruncate(t *testing.T) {
	if s := truncate(strings.Repeat("ä", 200), 301); !strings.HasSuffix(s, "…") || !utf8.ValidString(s) {
		t.Errorf("%q", s)
	}
}
