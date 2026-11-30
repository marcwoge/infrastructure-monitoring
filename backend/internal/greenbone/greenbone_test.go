// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package greenbone

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// fakeGVMD answers GMP commands on one end of a pipe with recorded responses; reply returns the response for a
// command (its element name and attributes).
type fakeGVMD struct {
	mu sync.Mutex
	// hangUp closes the connection after the first response (a truncated answer would otherwise wait for more)
	hangUp   bool
	commands []string // element names in order
	attrs    []map[string]string
	inner    []string // raw text of the command (for authenticate)
}

func (f *fakeGVMD) serve(t *testing.T, conn net.Conn, reply func(name string, attrs map[string]string, body string) string) {
	defer conn.Close()
	dec := xml.NewDecoder(conn)
	for {
		tok, err := dec.Token()
		if err != nil {
			return
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		attrs := map[string]string{}
		for _, a := range start.Attr {
			attrs[a.Name.Local] = a.Value
		}
		var inner struct {
			Inner string `xml:",innerxml"`
		}
		if err := dec.DecodeElement(&inner, &start); err != nil {
			return
		}
		f.mu.Lock()
		f.commands = append(f.commands, start.Name.Local)
		f.attrs = append(f.attrs, attrs)
		f.inner = append(f.inner, inner.Inner)
		f.mu.Unlock()
		if _, err := io.WriteString(conn, reply(start.Name.Local, attrs, inner.Inner)); err != nil || f.hangUp {
			return
		}
	}
}

func (f *fakeGVMD) dialer(t *testing.T, reply func(string, map[string]string, string) string) Dialer {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network != "unix" || addr != "/run/gvmd/gvmd.sock" {
			return nil, fmt.Errorf("unexpected dial %s %s", network, addr)
		}
		a, b := net.Pipe()
		go f.serve(t, b, reply)
		return a, nil
	}
}

func recorded(t *testing.T) func(string, map[string]string, string) string {
	return func(name string, attrs map[string]string, body string) string {
		switch name {
		case "get_version":
			return fixture(t, "version.xml")
		case "authenticate":
			if strings.Contains(body, "<password>s3cret&amp;&lt;x&gt;</password>") {
				return fixture(t, "auth_ok.xml")
			}
			return fixture(t, "auth_fail.xml")
		case "get_tasks":
			return fixture(t, "tasks.xml")
		case "get_reports":
			if attrs["report_id"] == "5e8f2a91-7c3d-4b6e-9a10-2d4c6e8f0a12" {
				return fixture(t, "report.xml")
			}
			return `<get_reports_response status="404" status_text="Failed to find report"/>`
		}
		return `<gmp_response status="400" status_text="Bogus command name"/>`
	}
}

func testJob() Job {
	return Job{Connection: 7, Address: "/run/gvmd/gvmd.sock", Username: "ironwatch", Password: "s3cret&<x>", MinQoD: DefaultMinQoD}
}

func TestFetchRecorded(t *testing.T) {
	f := &fakeGVMD{}
	rep := Fetch(context.Background(), testJob(), f.dialer(t, recorded(t)))
	if rep.Error != "" {
		t.Fatalf("error: %s", rep.Error)
	}
	if rep.Version != "22.7" || rep.Connection != 7 {
		t.Fatalf("version/connection: %+v", rep)
	}
	// the task without report and the audit are left out
	if len(rep.Reports) != 1 || rep.Reports[0].Task != "Servers weekly" || rep.Reports[0].Time != "2026-11-29T02:14:51Z" || rep.Reports[0].Results != 3 {
		t.Fatalf("reports: %+v", rep.Reports)
	}
	// log (0), false positive (-1) and QoD 30 are left out
	if len(rep.Results) != 3 {
		t.Fatalf("results: %+v", rep.Results)
	}
	r := rep.Results[0]
	if r.Host != "192.0.2.10" || r.Hostname != "web01.example.org" || r.Port != "443/tcp" || r.OID != "1.3.6.1.4.1.25623.1.0.900001" ||
		r.Severity != 9.8 || r.QoD != 80 || strings.Join(r.CVEs, ",") != "CVE-2026-10001,CVE-2026-10002" ||
		r.Solution != "Update to version 2.4.99 or later." || r.SolutionType != "VendorFix" || r.Task != "Servers weekly" {
		t.Fatalf("first result: %+v", r)
	}
	if rep.Results[1].Severity != 5.3 || len(rep.Results[1].CVEs) != 0 || rep.Results[1].SolutionType != "Mitigation" {
		t.Fatalf("second result: %+v", rep.Results[1])
	}
	// old style: CVEs in <cve>, solution in the tags
	old := rep.Results[2]
	if strings.Join(old.CVEs, ",") != "CVE-2026-10004,CVE-2026-10005" || old.Solution != "Upgrade the mail server." || old.SolutionType != "VendorFix" {
		t.Fatalf("old style result: %+v", old)
	}
	if Level(9.8) != "critical" || Level(7.5) != "high" || Level(5.3) != "medium" || Level(0.1) != "low" || Level(0) != "log" {
		t.Fatal("levels")
	}
	// commands: version, authenticate, tasks (scan tasks only, filter with paging), one report page with overrides and QoD
	if got := strings.Join(f.commands, ","); got != "get_version,authenticate,get_tasks,get_reports" {
		t.Fatalf("commands: %s", got)
	}
	if f.attrs[2]["usage_type"] != "scan" || !strings.Contains(f.attrs[2]["filter"], "rows=501") {
		t.Fatalf("get_tasks: %v", f.attrs[2])
	}
	rf := f.attrs[3]["filter"]
	if !strings.Contains(rf, "apply_overrides=1") || !strings.Contains(rf, "min_qod=70") || !strings.Contains(rf, "first=1") || !strings.Contains(rf, "sort-reverse=severity") || f.attrs[3]["format_id"] != xmlFormat {
		t.Fatalf("get_reports: %v", f.attrs[3])
	}
}

func TestFetchAuthFailure(t *testing.T) {
	j := testJob()
	j.Password = "wrong"
	f := &fakeGVMD{}
	rep := Fetch(context.Background(), j, f.dialer(t, recorded(t)))
	if !strings.Contains(rep.Error, "Authentication failed") || len(rep.Results) != 0 {
		t.Fatalf("expected authentication error: %+v", rep)
	}
	// the password never shows up in the error
	if strings.Contains(rep.Error, "wrong") {
		t.Fatal("password in error")
	}
}

func TestTaskFilterEscaped(t *testing.T) {
	j := testJob()
	j.TaskFilter = `name="prod" tag="a&b"`
	f := &fakeGVMD{}
	rep := Fetch(context.Background(), j, f.dialer(t, recorded(t)))
	if rep.Error != "" {
		t.Fatal(rep.Error)
	}
	if got := f.attrs[2]["filter"]; got != `name="prod" tag="a&b" rows=501 first=1` {
		t.Fatalf("filter: %q", got)
	}
}

// page builds a report page with n results starting at index from.
func page(from, n, total int) string {
	var b strings.Builder
	b.WriteString(`<get_reports_response status="200" status_text="OK"><report id="r"><report id="r"><results>`)
	for i := from; i < from+n; i++ {
		fmt.Fprintf(&b, `<result><name>Finding %d</name><host>192.0.2.%d</host><port>%d/tcp</port><nvt oid="1.3.6.1.4.1.25623.1.0.%d"><name>Finding %d</name></nvt><severity>7.5</severity><qod><value>80</value></qod></result>`,
			i, i%250+1, 1000+i%5000, i, i)
	}
	fmt.Fprintf(&b, `</results><result_count>%d<filtered>%d</filtered></result_count></report></report></get_reports_response>`, total, total)
	return b.String()
}

func TestPagingAndLimit(t *testing.T) {
	const total = 2500
	var firsts []string
	reply := func(name string, attrs map[string]string, body string) string {
		if name != "get_reports" {
			return recorded(t)(name, attrs, body)
		}
		var first int
		for _, kw := range strings.Fields(attrs["filter"]) {
			if v, ok := strings.CutPrefix(kw, "first="); ok {
				fmt.Sscan(v, &first)
				firsts = append(firsts, v)
			}
		}
		n := min(pageSize, total-first+1)
		return page(first, n, total)
	}
	f := &fakeGVMD{}
	c, err := Dial(context.Background(), testJob(), f.dialer(t, reply))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	res, more, err := c.ReportResults("5e8f2a91-7c3d-4b6e-9a10-2d4c6e8f0a12", 70, MaxResults)
	if err != nil || more || len(res) != total {
		t.Fatalf("all pages: %d %v %v", len(res), more, err)
	}
	if strings.Join(firsts, ",") != "1,1001,2001" {
		t.Fatalf("pages: %v", firsts)
	}
	res, more, err = c.ReportResults("5e8f2a91-7c3d-4b6e-9a10-2d4c6e8f0a12", 70, 1500)
	if err != nil || !more || len(res) != 1500 {
		t.Fatalf("limit: %d %v %v", len(res), more, err)
	}
	if _, _, err := c.ReportResults(`x" injected="1`, 70, 10); err == nil {
		t.Fatal("report ID not checked")
	}
}

// gvmd's "Max Rows Per Page" may be lower than the rows asked for: shorter pages are not the end.
func TestShortPages(t *testing.T) {
	const total, maxRows = 2500, 300
	var firsts []string
	reply := func(name string, attrs map[string]string, body string) string {
		if name != "get_reports" {
			return recorded(t)(name, attrs, body)
		}
		var first int
		for _, kw := range strings.Fields(attrs["filter"]) {
			if v, ok := strings.CutPrefix(kw, "first="); ok {
				fmt.Sscan(v, &first)
				firsts = append(firsts, v)
			}
		}
		return page(first, max(0, min(maxRows, total-first+1)), total)
	}
	f := &fakeGVMD{}
	c, err := Dial(context.Background(), testJob(), f.dialer(t, reply))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	res, more, err := c.ReportResults("5e8f2a91-7c3d-4b6e-9a10-2d4c6e8f0a12", 70, MaxResults)
	if err != nil || more || len(res) != total {
		t.Fatalf("short pages: %d %v %v (pages %v)", len(res), more, err, firsts)
	}
	if firsts[1] != "301" || len(firsts) != 9 {
		t.Fatalf("pages: %v", firsts)
	}

	// without a filtered count, an empty page ends the report
	reply2 := func(name string, attrs map[string]string, body string) string {
		if name != "get_reports" {
			return recorded(t)(name, attrs, body)
		}
		var first int
		for _, kw := range strings.Fields(attrs["filter"]) {
			if v, ok := strings.CutPrefix(kw, "first="); ok {
				fmt.Sscan(v, &first)
			}
		}
		return strings.Replace(page(first, max(0, min(maxRows, 700-first+1)), 0), "<filtered>0</filtered>", "", 1)
	}
	c2, err := Dial(context.Background(), testJob(), (&fakeGVMD{}).dialer(t, reply2))
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if res, more, err := c2.ReportResults("5e8f2a91-7c3d-4b6e-9a10-2d4c6e8f0a12", 70, MaxResults); err != nil || more || len(res) != 700 {
		t.Fatalf("no count: %d %v %v", len(res), more, err)
	}
}

func TestTaskCapTruncates(t *testing.T) {
	reply := func(name string, attrs map[string]string, body string) string {
		if name != "get_tasks" {
			return recorded(t)(name, attrs, body)
		}
		var b strings.Builder
		b.WriteString(`<get_tasks_response status="200" status_text="OK">`)
		for i := 0; i <= MaxTasks; i++ {
			fmt.Fprintf(&b, `<task id="00000000-0000-4000-8000-%012d"><name>Task %d</name><usage_type>scan</usage_type></task>`, i, i)
		}
		b.WriteString(`</get_tasks_response>`)
		return b.String()
	}
	rep := Fetch(context.Background(), testJob(), (&fakeGVMD{}).dialer(t, reply))
	if rep.Error != "" || !rep.Truncated {
		t.Fatalf("task cap must truncate: %+v", rep.Truncated)
	}
}

func TestKeepMostSevere(t *testing.T) {
	r := []Result{{OID: "a", Severity: 5}, {OID: "b", Severity: 9.8}, {OID: "c", Severity: 7.5}, {OID: "d", Severity: 9.8}}
	got := keepMostSevere(r, 3)
	if len(got) != 3 || got[0].OID != "b" || got[1].OID != "d" || got[2].OID != "c" {
		t.Fatalf("kept: %+v", got)
	}
}

func TestMalformedAndHugeResponses(t *testing.T) {
	cases := map[string]string{
		"not xml":  "HTTP/1.1 400 Bad Request\r\n\r\n",
		"doctype":  `<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><get_version_response status="200"><version>&e;</version></get_version_response>`,
		"entity":   `<get_version_response status="200"><version>&e;</version></get_version_response>`,
		"charset":  `<?xml version="1.0" encoding="ISO-8859-1"?><get_version_response status="200"/>`,
		"unclosed": `<get_version_response status="200"><version>22.7`,
	}
	for name, resp := range cases {
		t.Run(name, func(t *testing.T) {
			f := &fakeGVMD{hangUp: true}
			rep := Fetch(context.Background(), testJob(), f.dialer(t, func(string, map[string]string, string) string { return resp }))
			if rep.Error == "" {
				t.Fatalf("no error for %s", name)
			}
			if strings.Contains(rep.Error, "root:") {
				t.Fatal("external entity expanded")
			}
		})
	}

	// a response above the limit is refused without reading it all
	f := &fakeGVMD{}
	huge := `<get_version_response status="200"><version>` + strings.Repeat("x", 4096) + `</version></get_version_response>`
	c, err := Dial(context.Background(), testJob(), f.dialer(t, func(string, map[string]string, string) string { return huge }))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.maxResponse = 1024
	if _, err := c.Version(); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("expected ErrTooLarge, got %v", err)
	}
}

func TestCheckJob(t *testing.T) {
	good := []string{"gvm.example.org:9390", "192.0.2.5:9390", "[2001:db8::5]:9390", "/run/gvmd/gvmd.sock"}
	for _, a := range good {
		if err := CheckAddress(a); err != nil {
			t.Errorf("%s: %v", a, err)
		}
	}
	bad := []string{"", "gvm.example.org", "gvm.example.org:0", "gvm.example.org:70000", "https://gvm.example.org:9390", "user@gvm:9390", "relative/path"}
	for _, a := range bad {
		if err := CheckAddress(a); err == nil {
			t.Errorf("%s accepted", a)
		}
	}
	if _, err := CheckFilter("name~prod rows=10"); err == nil {
		t.Error("rows= accepted")
	}
	if _, err := CheckFilter("name~prod\n"); err == nil {
		t.Error("control character accepted")
	}
	if f, err := CheckJob(Job{Address: "gvm.example.org:9390", MinQoD: 101}); f != "minQod" || err == nil {
		t.Error("QoD not checked")
	}
	if _, err := tlsConfig(Job{Address: "gvm.example.org:9390", VerifyTLS: true, CA: "not a pem"}); err == nil {
		t.Error("bad CA accepted")
	}
	cfg, err := tlsConfig(Job{Address: "gvm.example.org:9390", VerifyTLS: true})
	if err != nil || cfg.InsecureSkipVerify || cfg.ServerName != "gvm.example.org" {
		t.Errorf("TLS verification must be on: %+v %v", cfg, err)
	}
}
