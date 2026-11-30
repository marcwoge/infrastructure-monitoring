// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

// Package greenbone imports the results of network vulnerability scans from an existing Greenbone Community Edition
// / OpenVAS installation. It speaks the small part of the Greenbone Management Protocol (GMP, XML over a TLS
// connection to gvmd or over its unix socket) needed to read them: authenticate, get_version, get_tasks and
// get_reports. It only reads: the scans themselves are scheduled by the administrator in Greenbone.
//
// The same code runs in the Ironwatch core (Greenbone reachable from the server) and in the runner of a site
// collector (Greenbone in a remote network): both turn the last report of each scan task into a Report.
package greenbone

import (
	"errors"
	"fmt"
	"strings"
)

const (
	// DefaultPort is gvmd's usual GMP port when it listens on TCP (TLS).
	DefaultPort = 9390
	// DefaultMinQoD is Greenbone's own default quality of detection threshold: results below it are mostly guesses
	// (e.g. a version taken from a banner that backports fixes).
	DefaultMinQoD = 70
	// DefaultIntervalMinutes is how often the reports are read again.
	DefaultIntervalMinutes = 60
	MinIntervalMinutes     = 15
	MaxIntervalMinutes     = 1440

	// MaxResponse caps one GMP response (bytes); results are read in pages of pageSize.
	MaxResponse = 32 << 20
	// MaxResults caps the results imported per connection (a sanity limit far above a real scan of a few networks).
	MaxResults = 50000
	// MaxTasks caps the scan tasks read per connection.
	MaxTasks = 500
	// MaxFilter is the longest task filter accepted.
	MaxFilter = 200

	pageSize = 1000
	// xmlFormat is the ID of gvmd's built-in XML report format (the same in all versions).
	xmlFormat = "a994b278-1f62-11e1-96ac-406186ea4fc5"
)

// Job is what the reader needs to fetch the reports of one connection (sent to a site collector's runner).
type Job struct {
	Connection int64 `json:"connection"`
	// Address: host:port (TLS), or the absolute path of gvmd's unix socket
	Address  string `json:"address"`
	Username string `json:"username"`
	Password string `json:"password"`
	// VerifyTLS checks the certificate of gvmd (against CA, or the system's roots when CA is empty)
	VerifyTLS bool   `json:"verifyTls"`
	CA        string `json:"ca,omitempty"`
	// MinQoD: results with a lower quality of detection are left out
	MinQoD int `json:"minQod"`
	// TaskFilter: a GMP filter selecting the tasks whose reports are read ("" = all scan tasks)
	TaskFilter string `json:"taskFilter,omitempty"`
}

// Report is the outcome of one fetch: the last report of each task and their results. Error is set when the fetch
// failed (the results are then incomplete and must not replace the stored ones).
type Report struct {
	Connection int64        `json:"connection"`
	Error      string       `json:"error,omitempty"`
	Version    string       `json:"version,omitempty"` // GMP version of gvmd
	Reports    []TaskReport `json:"reports"`
	Results    []Result     `json:"results"`
	// Truncated: MaxResults was reached, the rest was left out
	Truncated bool `json:"truncated,omitempty"`
}

// TaskReport is the report read for one task.
type TaskReport struct {
	TaskID   string `json:"taskId"`
	Task     string `json:"task"`
	ReportID string `json:"reportId"`
	// Time: end of the scan (or its start while gvmd has no end), as gvmd reports it (RFC 3339)
	Time    string `json:"time"`
	Results int    `json:"results"`
}

// Result is one finding: a vulnerability test (NVT) that found something on a port of a host.
type Result struct {
	Host     string   `json:"host"`               // IP address scanned
	Hostname string   `json:"hostname,omitempty"` // name gvmd knows for it (target or reverse DNS)
	Port     string   `json:"port"`               // e.g. "443/tcp", "general/tcp", "package"
	OID      string   `json:"oid"`                // NVT OID
	Name     string   `json:"name"`
	Severity float64  `json:"severity"` // CVSS score after overrides
	QoD      int      `json:"qod"`
	CVEs     []string `json:"cves,omitempty"`
	Solution string   `json:"solution,omitempty"`
	// SolutionType: VendorFix, Workaround, Mitigation, NoneAvailable, WillNotFix
	SolutionType string `json:"solutionType,omitempty"`
	Task         string `json:"task,omitempty"`
}

// Level maps a CVSS score to the severities used across Ironwatch (as Greenbone does: 9 critical, 7 high, 4 medium,
// above 0 low; 0 is a log message, negative a false positive).
func Level(score float64) string {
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
	return "log"
}

// CheckJob validates the configuration part of a job.
func CheckJob(j Job) (field string, err error) {
	if err := CheckAddress(j.Address); err != nil {
		return "address", err
	}
	if j.MinQoD < 0 || j.MinQoD > 100 {
		return "minQod", errors.New("between 0 and 100")
	}
	if field, err := CheckFilter(j.TaskFilter); err != nil {
		return field, err
	}
	return "", nil
}

// CheckAddress accepts host:port or an absolute unix socket path.
func CheckAddress(a string) error {
	if strings.HasPrefix(a, "/") {
		if len(a) > 200 || strings.ContainsAny(a, "\x00\n\r") {
			return errors.New("invalid socket path")
		}
		return nil
	}
	host, port, ok := strings.Cut(a, ":")
	if i := strings.LastIndex(a, ":"); strings.HasPrefix(a, "[") && i > 0 {
		host, port, ok = strings.Trim(a[:i], "[]"), a[i+1:], true
	}
	if !ok || host == "" || port == "" || len(a) > 260 || strings.ContainsAny(a, " /\\@?#\x00\n\r") {
		return fmt.Errorf("host:port (GMP port, usually %d) or the path of gvmd's unix socket", DefaultPort)
	}
	n := 0
	for _, c := range port {
		if c < '0' || c > '9' {
			return errors.New("invalid port")
		}
		n = n*10 + int(c-'0')
		if n > 65535 {
			return errors.New("invalid port")
		}
	}
	if n == 0 {
		return errors.New("invalid port")
	}
	return nil
}

// CheckFilter accepts a GMP filter for the tasks (it is escaped when sent; it only selects tasks).
func CheckFilter(f string) (string, error) {
	if len(f) > MaxFilter {
		return "taskFilter", fmt.Errorf("at most %d characters", MaxFilter)
	}
	for _, r := range f {
		if r < 0x20 || r == 0x7f {
			return "taskFilter", errors.New("control characters are not allowed")
		}
	}
	for _, kw := range strings.Fields(f) {
		k := strings.ToLower(kw)
		// paging is up to the reader
		if strings.HasPrefix(k, "rows=") || strings.HasPrefix(k, "first=") {
			return "taskFilter", errors.New("rows= and first= are set by Ironwatch")
		}
	}
	return "", nil
}
