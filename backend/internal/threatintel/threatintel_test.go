// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package threatintel

import (
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func gz(s string) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return b.Bytes()
}

func TestRefreshAndLookup(t *testing.T) {
	fail := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		switch r.URL.Path {
		case "/kev.json":
			_, _ = w.Write([]byte(`{"dateReleased":"2026-11-23T12:54:37.9646Z","count":2,"vulnerabilities":[
				{"cveID":"CVE-2026-111497","vendorProject":"Google","product":"Brotli","vulnerabilityName":"Google Brotli Memory Corruption","dateAdded":"2026-10-27","dueDate":"2026-11-17","knownRansomwareCampaignUse":"Unknown"},
				{"cveID":"CVE-2024-0001","dateAdded":"2024-01-02","dueDate":"2024-01-23","knownRansomwareCampaignUse":"Known"}]}`))
		case "/debian.json":
			_, _ = w.Write([]byte(debianJSON))
		case "/epss.csv.gz":
			_, _ = w.Write(gz("#model_version:v2026.06.15,score_date:2026-11-23T12:00:23Z\ncve,epss,percentile\nCVE-1999-0001,0.04753,0.921\nCVE-2026-111497,0.99931,0.9997\nCVE-2026-77692,0.066,0.94\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	s := New()
	s.KEVURL, s.EPSSURL, s.DebianURL = srv.URL+"/kev.json", srv.URL+"/epss.csv.gz", srv.URL+"/debian.json"
	s.EOLURL = ""
	if err := s.Refresh(context.Background(), []string{"CVE-2026-111497", "cve-2026-77692", "CVE-2020-0000"}); err != nil {
		t.Fatal(err)
	}
	st := s.Status()
	if st.KEVCount != 2 || st.EPSSCount != 2 || st.EPSSDate != "2026-11-23" || st.KEVDate != "2026-11-23" || st.Error != "" || st.UpdatedAt.IsZero() {
		t.Errorf("status: %+v", st)
	}
	in := s.Lookup("cve-2026-111497")
	if !in.KEV || in.KEVAdded != "2026-10-27" || in.Ransomware || in.EPSS != 0.99931 || in.Percentile != 0.9997 || !in.EPSSScored {
		t.Errorf("brotli: %+v", in)
	}
	if in := s.Lookup("CVE-2024-0001"); !in.KEV || !in.Ransomware || in.EPSSScored {
		t.Errorf("ransomware: %+v", in)
	}
	if in := s.Lookup("CVE-1999-0001"); in.EPSSScored {
		t.Error("EPSS of CVEs not present in the systems must not be kept")
	}
	if ex := s.Exploited([]string{"CVE-2026-77692", "CVE-2026-111497"}); len(ex) != 1 || ex[0] != "CVE-2026-111497" {
		t.Errorf("exploited: %v", ex)
	}

	// a failed refresh keeps the old data and reports the error
	fail = true
	if err := s.Refresh(context.Background(), nil); err == nil {
		t.Fatal("expected error")
	}
	if st := s.Status(); st.Error == "" || st.ErrorSince.IsZero() || st.KEVCount != 2 || !s.Lookup("CVE-2026-111497").KEV {
		t.Errorf("after failure: %+v", st)
	}
}

const debianJSON = `{
 "linux": {
  "CVE-2026-31536": {"description": "x", "scope": "local", "releases": {
    "bookworm": {"status": "open", "repositories": {"bookworm": "6.1.176-1"}, "urgency": "not yet assigned"},
    "trixie": {"status": "open", "repositories": {"trixie": "6.12.117-1", "trixie-security": "6.12.118-1"}, "urgency": "not yet assigned", "nodsa": "Minor issue", "nodsa_reason": "postponed"},
    "sid": {"status": "resolved", "repositories": {"sid": "7.3.5-1"}, "fixed_version": "7.3.5-1", "urgency": "not yet assigned"}}},
  "CVE-2026-53246": {"releases": {
    "trixie": {"status": "resolved", "repositories": {"trixie-security": "6.12.118-1"}, "fixed_version": "6.12.118-1", "urgency": "not yet assigned"}}},
  "CVE-1999-0001": {"releases": {"trixie": {"status": "open"}}}
 },
 "linux-base": {
  "CVE-2026-53246": {"releases": {"trixie": {"status": "resolved", "fixed_version": "0", "urgency": "unimportant"}}}
 },
 "openssl": {
  "CVE-2026-77692": {"releases": {"trixie": {"status": "undetermined"}}}
 },
 "curl": {
  "CVE-2026-77692": {"releases": {"trixie": {"status": "resolved", "fixed_version": "8.14.1-2+deb13u1"}}}
 }
}`

func TestDebianTracker(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/debian.json":
			_, _ = w.Write([]byte(debianJSON))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	s := New()
	s.KEVURL, s.EPSSURL, s.DebianURL = srv.URL+"/none", srv.URL+"/none", srv.URL+"/debian.json"
	s.EOLURL = ""
	_ = s.Refresh(context.Background(), []string{"CVE-2026-31536", "CVE-2026-53246", "CVE-2026-77692"}) // KEV/EPSS fail
	if st := s.Status(); st.DebianCount != 3 {
		t.Fatalf("status: %+v", st)
	}
	bins := []string{"linux-image-cloud-amd64"}
	if f, ok := s.Debian("cve-2026-31536", "trixie", bins); !ok || f.Status != "open" || f.NoDSA != "postponed" || f.Package != "linux" || f.FixedVersion != "" {
		t.Errorf("open in trixie: %+v %v", f, ok)
	}
	if f, _ := s.Debian("CVE-2026-31536", "sid", bins); f.Status != "fixed" || f.FixedVersion != "7.3.5-1" {
		t.Errorf("fixed in sid: %+v", f)
	}
	if _, ok := s.Debian("CVE-2026-31536", "bullseye", bins); ok {
		t.Error("release not in the tracker must be unknown")
	}
	// listed for linux and linux-base: the binary package picks the source package
	if f, _ := s.Debian("CVE-2026-53246", "trixie", bins); f.Package != "linux" || f.Status != "fixed" || f.FixedVersion != "6.12.118-1" {
		t.Errorf("linux: %+v", f)
	}
	if f, _ := s.Debian("CVE-2026-53246", "trixie", []string{"linux-base"}); f.Status != "notAffected" {
		t.Errorf("linux-base: %+v", f)
	}
	// no name matches: the least favourable state
	if f, _ := s.Debian("CVE-2026-77692", "trixie", []string{"libssl3"}); f.Status != "undetermined" || f.Package != "openssl" {
		t.Errorf("ambiguous: %+v", f)
	}
	if _, ok := s.Debian("CVE-1999-0001", "trixie", bins); ok {
		t.Error("CVEs not present in the systems must not be kept")
	}
}

func TestDebianRelease(t *testing.T) {
	for _, c := range [][3]string{{"debian", "13", "trixie"}, {"Debian", "12.8", "bookworm"}, {"debian", "11", "bullseye"}, {"ubuntu", "24.04", ""}, {"debian", "", ""}} {
		if got := DebianRelease(c[0], c[1]); got != c[2] {
			t.Errorf("%s %s: %q", c[0], c[1], got)
		}
	}
}
