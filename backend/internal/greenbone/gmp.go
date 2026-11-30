// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package greenbone

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Dialer opens the connection to gvmd (the core passes its guarded dialer).
type Dialer func(ctx context.Context, network, addr string) (net.Conn, error)

// FetchTimeout bounds a whole fetch (login, tasks and all report pages).
const FetchTimeout = 10 * time.Minute

// ErrTooLarge is returned for a GMP response above MaxResponse.
var ErrTooLarge = errors.New("GMP response too large")

// Client is an authenticated GMP connection. It is not safe for concurrent use (GMP is request/response).
type Client struct {
	conn net.Conn
	lim  *limitReader
	dec  *xml.Decoder
	// maxResponse: per response (MaxResponse; smaller in tests)
	maxResponse int64
}

// limitReader fails once more than n bytes were read since the last reset (one response).
type limitReader struct {
	r io.Reader
	n int64
}

func (l *limitReader) Read(p []byte) (int, error) {
	if l.n <= 0 {
		return 0, ErrTooLarge
	}
	if int64(len(p)) > l.n {
		p = p[:l.n]
	}
	n, err := l.r.Read(p)
	l.n -= int64(n)
	return n, err
}

// Dial connects to gvmd: TLS for host:port, plain for a unix socket path. The connection's deadline follows ctx
// (FetchTimeout without one).
func Dial(ctx context.Context, j Job, dial Dialer) (*Client, error) {
	if dial == nil {
		dial = (&net.Dialer{Timeout: 15 * time.Second}).DialContext
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(FetchTimeout)
	}
	if strings.HasPrefix(j.Address, "/") {
		conn, err := dial(ctx, "unix", j.Address)
		if err != nil {
			return nil, err
		}
		_ = conn.SetDeadline(deadline)
		return NewClient(conn), nil
	}
	cfg, err := tlsConfig(j)
	if err != nil {
		return nil, err
	}
	raw, err := dial(ctx, "tcp", j.Address)
	if err != nil {
		return nil, err
	}
	_ = raw.SetDeadline(deadline)
	conn := tls.Client(raw, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, fmt.Errorf("TLS: %w", err)
	}
	return NewClient(conn), nil
}

func tlsConfig(j Job) (*tls.Config, error) {
	host, _, err := net.SplitHostPort(j.Address)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	if !j.VerifyTLS {
		// the administrator switched verification off (self-signed certificate of a default installation)
		cfg.InsecureSkipVerify = true //nolint:gosec // explicit setting of the connection
		return cfg, nil
	}
	if strings.TrimSpace(j.CA) != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(j.CA)) {
			return nil, errors.New("CA certificate: no PEM certificate found")
		}
		cfg.RootCAs = pool
	}
	return cfg, nil
}

// NewClient speaks GMP on an open connection.
func NewClient(conn net.Conn) *Client {
	c := &Client{conn: conn, maxResponse: MaxResponse}
	c.lim = &limitReader{r: conn}
	c.dec = xml.NewDecoder(bufio.NewReader(c.lim))
	c.dec.Strict = true
	// no DTD is expected from gvmd; entities other than the XML built-ins fail in strict mode (and are never
	// expanded by encoding/xml)
	c.dec.Entity = nil
	c.dec.CharsetReader = func(charset string, input io.Reader) (io.Reader, error) {
		if strings.EqualFold(charset, "utf-8") || strings.EqualFold(charset, "us-ascii") {
			return input, nil
		}
		return nil, fmt.Errorf("unsupported charset %q", charset)
	}
	return c
}

func (c *Client) Close() error { return c.conn.Close() }

// status is the status of every GMP response.
type status struct {
	Status     string `xml:"status,attr"`
	StatusText string `xml:"status_text,attr"`
}

func (s status) err(cmd string) error {
	if strings.HasPrefix(s.Status, "2") {
		return nil
	}
	if s.Status == "" {
		return fmt.Errorf("%s: no GMP status in the response", cmd)
	}
	return &CommandError{Command: cmd, Status: s.Status, Text: s.StatusText}
}

// CommandError is a GMP response with an error status.
type CommandError struct {
	Command, Status, Text string
}

func (e *CommandError) Error() string {
	return fmt.Sprintf("%s: GMP status %s %s", e.Command, e.Status, e.Text)
}

// command sends one command and decodes its response (one XML element) into out, which must embed status.
func (c *Client) command(name, cmd string, out any) error {
	if _, err := io.WriteString(c.conn, cmd); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	c.lim.n = c.maxResponse
	// skip what precedes the response element (e.g. an XML declaration), then decode it
	for {
		tok, err := c.dec.Token()
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if err := c.dec.DecodeElement(out, &t); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			return nil
		case xml.Directive:
			return fmt.Errorf("%s: unexpected XML directive", name)
		case xml.CharData:
			if len(strings.TrimSpace(string(t))) > 0 {
				return fmt.Errorf("%s: not a GMP response", name)
			}
		}
	}
}

func esc(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// Version asks gvmd for its GMP version (allowed before authentication).
func (c *Client) Version() (string, error) {
	var resp struct {
		status
		Version string `xml:"version"`
	}
	if err := c.command("get_version", "<get_version/>", &resp); err != nil {
		return "", err
	}
	return strings.TrimSpace(resp.Version), resp.err("get_version")
}

// Authenticate logs in; GMP needs it once per connection.
func (c *Client) Authenticate(user, password string) error {
	var resp status
	cmd := "<authenticate><credentials><username>" + esc(user) + "</username><password>" + esc(password) +
		"</password></credentials></authenticate>"
	if err := c.command("authenticate", cmd, &resp); err != nil {
		return err
	}
	return resp.err("authenticate")
}

// Task is a scan task with its last finished report.
type Task struct {
	ID, Name   string
	ReportID   string // "" = never finished
	ReportTime string
}

type tasksResponse struct {
	status
	Tasks []struct {
		ID         string `xml:"id,attr"`
		Name       string `xml:"name"`
		UsageType  string `xml:"usage_type"`
		LastReport struct {
			Report struct {
				ID        string `xml:"id,attr"`
				Timestamp string `xml:"timestamp"`
				ScanStart string `xml:"scan_start"`
				ScanEnd   string `xml:"scan_end"`
			} `xml:"report"`
		} `xml:"last_report"`
	} `xml:"task"`
}

// uuidLike: IDs of gvmd objects (UUIDs); anything else is not put into a command.
var uuidLike = regexp.MustCompile(`^[0-9a-fA-F-]{1,64}$`)

// Tasks lists the scan tasks (not compliance audits) matching filter, at most MaxTasks; more reports whether there
// were more.
func (c *Client) Tasks(filter string) (out []Task, more bool, err error) {
	f := strings.TrimSpace(filter + " rows=" + strconv.Itoa(MaxTasks+1) + " first=1")
	var resp tasksResponse
	if err := c.command("get_tasks", `<get_tasks usage_type="scan" details="0" filter="`+esc(f)+`"/>`, &resp); err != nil {
		return nil, false, err
	}
	if err := resp.err("get_tasks"); err != nil {
		return nil, false, err
	}
	out = make([]Task, 0, len(resp.Tasks))
	for _, t := range resp.Tasks {
		if t.UsageType != "" && t.UsageType != "scan" {
			continue
		}
		r := t.LastReport.Report
		tk := Task{ID: t.ID, Name: strings.TrimSpace(t.Name)}
		if uuidLike.MatchString(r.ID) {
			tk.ReportID = r.ID
			tk.ReportTime = firstNonEmpty(r.ScanEnd, r.Timestamp, r.ScanStart)
		}
		if len(out) == MaxTasks {
			return out, true, nil
		}
		out = append(out, tk)
	}
	return out, false, nil
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s = strings.TrimSpace(s); s != "" {
			return s
		}
	}
	return ""
}

// gmpResult is a <result> of a report.
type gmpResult struct {
	Name string `xml:"name"`
	Host struct {
		Addr     string `xml:",chardata"`
		Hostname string `xml:"hostname"`
	} `xml:"host"`
	Port string `xml:"port"`
	NVT  struct {
		OID      string `xml:"oid,attr"`
		Name     string `xml:"name"`
		CVSSBase string `xml:"cvss_base"`
		Tags     string `xml:"tags"`
		Solution struct {
			Type string `xml:"type,attr"`
			Text string `xml:",chardata"`
		} `xml:"solution"`
		Refs []struct {
			Type string `xml:"type,attr"`
			ID   string `xml:"id,attr"`
		} `xml:"refs>ref"`
		CVE string `xml:"cve"` // GMP 7/8: comma-separated list
	} `xml:"nvt"`
	Severity string `xml:"severity"`
	QoD      struct {
		Value string `xml:"value"`
	} `xml:"qod"`
}

type reportResponse struct {
	status
	Report struct {
		Inner struct {
			Results     []gmpResult `xml:"results>result"`
			ResultCount struct {
				Filtered string `xml:"filtered"`
			} `xml:"result_count"`
		} `xml:"report"`
	} `xml:"report"`
}

var cvePattern = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// tags parses the NVT tags ("key=value|key=value").
func tags(s string) map[string]string {
	out := map[string]string{}
	for _, kv := range strings.Split(s, "|") {
		if k, v, ok := strings.Cut(kv, "="); ok {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out
}

// convert turns a GMP result into a Result; ok is false for log messages, false positives and results below minQoD.
func convert(g gmpResult, minQoD int) (Result, bool) {
	sev, err := strconv.ParseFloat(strings.TrimSpace(g.Severity), 64)
	if err != nil {
		return Result{}, false
	}
	qod, err := strconv.Atoi(strings.TrimSpace(g.QoD.Value))
	if err != nil {
		qod = 0
	}
	if sev <= 0 || qod < minQoD {
		return Result{}, false
	}
	r := Result{
		Host: strings.TrimSpace(g.Host.Addr), Hostname: strings.TrimSpace(g.Host.Hostname), Port: strings.TrimSpace(g.Port),
		OID: strings.TrimSpace(g.NVT.OID), Name: strings.TrimSpace(firstNonEmpty(g.NVT.Name, g.Name)), Severity: sev, QoD: qod,
		Solution: strings.TrimSpace(g.NVT.Solution.Text), SolutionType: strings.TrimSpace(g.NVT.Solution.Type),
	}
	if r.Host == "" || r.OID == "" {
		return Result{}, false
	}
	if r.Solution == "" || r.SolutionType == "" {
		// gvmd before 20.08 keeps the solution in the tags
		t := tags(g.NVT.Tags)
		if r.Solution == "" {
			r.Solution = t["solution"]
		}
		if r.SolutionType == "" {
			r.SolutionType = t["solution_type"]
		}
	}
	seen := map[string]bool{}
	add := func(id string) {
		id = strings.ToUpper(strings.TrimSpace(id))
		if cvePattern.MatchString(id) && !seen[id] && len(r.CVEs) < 200 {
			seen[id] = true
			r.CVEs = append(r.CVEs, id)
		}
	}
	for _, ref := range g.NVT.Refs {
		if strings.EqualFold(ref.Type, "cve") {
			add(ref.ID)
		}
	}
	if g.NVT.CVE != "" && !strings.EqualFold(strings.TrimSpace(g.NVT.CVE), "NOCVE") {
		for _, id := range strings.Split(g.NVT.CVE, ",") {
			add(id)
		}
	}
	return r, true
}

// maxPages bounds the pages read per report (a gvmd that ignores first= would otherwise be asked forever).
const maxPages = 2 * MaxResults / 100

// ReportResults reads the results of a report page by page, most severe first (at most limit), applying Greenbone's
// overrides and leaving out results below minQoD. more reports whether the limit cut the report short. Pages may be
// shorter than asked for (gvmd's "Max Rows Per Page" setting): the next page starts after the results received, until
// an empty page or the filtered count is reached.
func (c *Client) ReportResults(reportID string, minQoD, limit int) (out []Result, more bool, err error) {
	if !uuidLike.MatchString(reportID) {
		return nil, false, fmt.Errorf("invalid report ID %q", reportID)
	}
	first := 1
	for pages := 0; ; pages++ {
		if pages == maxPages {
			return out, true, nil
		}
		f := fmt.Sprintf("apply_overrides=1 min_qod=%d levels=chml rows=%d first=%d sort-reverse=severity", minQoD, pageSize, first)
		cmd := `<get_reports report_id="` + esc(reportID) + `" format_id="` + xmlFormat + `" details="1" ignore_pagination="0" filter="` + esc(f) + `"/>`
		var resp reportResponse
		if err := c.command("get_reports", cmd, &resp); err != nil {
			return out, false, err
		}
		if err := resp.err("get_reports"); err != nil {
			return out, false, err
		}
		page := resp.Report.Inner.Results
		for _, g := range page {
			r, ok := convert(g, minQoD)
			if !ok {
				continue
			}
			if len(out) >= limit {
				return out, true, nil
			}
			out = append(out, r)
		}
		first += len(page)
		total, _ := strconv.Atoi(strings.TrimSpace(resp.Report.Inner.ResultCount.Filtered))
		if len(page) == 0 || (total > 0 && first > total) {
			return out, false, nil
		}
	}
}

// keepMostSevere orders results by severity (highest first, stable) and keeps at most n.
func keepMostSevere(r []Result, n int) []Result {
	sort.SliceStable(r, func(i, j int) bool { return r[i].Severity > r[j].Severity })
	if len(r) > n {
		r = r[:n]
	}
	return r
}

// Fetch logs in and reads the last report of every selected task. A failure is reported in Report.Error.
func Fetch(ctx context.Context, j Job, dial Dialer) Report {
	rep := Report{Connection: j.Connection, Reports: []TaskReport{}, Results: []Result{}}
	ctx, cancel := context.WithTimeout(ctx, FetchTimeout)
	defer cancel()
	c, err := Dial(ctx, j, dial)
	if err != nil {
		rep.Error = "connect: " + err.Error()
		return rep
	}
	defer c.Close()
	// the connection's deadline ends a hanging gvmd; a cancelled context closes it right away
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if err := c.fetch(j, &rep); err != nil {
		rep.Error = err.Error()
		if ctx.Err() != nil {
			rep.Error = "timeout: " + rep.Error
		}
	}
	return rep
}

func (c *Client) fetch(j Job, rep *Report) error {
	if v, err := c.Version(); err == nil {
		rep.Version = v
	} else if _, ok := err.(*CommandError); !ok {
		return err // not even a GMP answer
	}
	if err := c.Authenticate(j.Username, j.Password); err != nil {
		return err
	}
	tasks, more, err := c.Tasks(j.TaskFilter)
	if err != nil {
		return err
	}
	rep.Truncated = more
	// every task is read (most severe results first); above MaxResults in all, the least severe go
	for _, t := range tasks {
		if t.ReportID == "" {
			continue
		}
		res, more, err := c.ReportResults(t.ReportID, j.MinQoD, MaxResults)
		if err != nil {
			return fmt.Errorf("task %q: %w", t.Name, err)
		}
		for i := range res {
			res[i].Task = t.Name
		}
		rep.Truncated = rep.Truncated || more
		rep.Results = append(rep.Results, res...)
		if len(rep.Results) > MaxResults {
			rep.Results, rep.Truncated = keepMostSevere(rep.Results, MaxResults), true
		}
		rep.Reports = append(rep.Reports, TaskReport{TaskID: t.ID, Task: t.Name, ReportID: t.ReportID, Time: t.ReportTime, Results: len(res)})
	}
	return nil
}
