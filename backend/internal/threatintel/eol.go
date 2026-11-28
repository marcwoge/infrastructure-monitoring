// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package threatintel

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// DefaultEOLURL is the complete data of endoflife.date (all products with their release cycles, ~3 MB).
const DefaultEOLURL = "https://endoflife.date/api/v1/products/full"

// SoonDays: a cycle whose support ends within this many days is reported as "soon".
const SoonDays = 180

// Lifecycle is the support state of one product release cycle (e.g. Debian 12, .NET 8.0).
type Lifecycle struct {
	Product      string `json:"product"`          // endoflife.date id, e.g. debian
	ProductLabel string `json:"productLabel"`     // e.g. Debian
	Cycle        string `json:"cycle"`            // e.g. 12
	CycleLabel   string `json:"cycleLabel"`       // e.g. 12 (Bookworm)
	EOL          string `json:"eol,omitempty"`    // end of support (security updates), YYYY-MM-DD; "" = not announced
	Status       string `json:"status"`           // eol, soon, supported
	DaysLeft     *int   `json:"daysLeft"`         // days until EOL (negative = past); nil without a date
	Latest       string `json:"latest,omitempty"` // latest version of the cycle
	LTS          bool   `json:"lts,omitempty"`
}

type eolRelease struct {
	name, label, eol, latest string
	isEOL, lts               bool
}

type eolProduct struct {
	label    string
	releases []eolRelease
}

// osProducts maps the platform Wazuh reports (host.os.platform) to the endoflife.date product.
var osProducts = map[string]string{
	"debian": "debian", "ubuntu": "ubuntu", "rhel": "rhel", "centos": "centos", "rocky": "rocky-linux",
	"almalinux": "almalinux", "ol": "oracle-linux", "amzn": "amazon-linux", "alpine": "alpine-linux",
	"sles": "sles", "opensuse-leap": "opensuse", "opensuse": "opensuse", "fedora": "fedora", "darwin": "macos",
	"freebsd": "freebsd", "linuxmint": "linuxmint",
}

// pkgRule recognises software whose vendor support matters for the system. Linux packages of the distribution
// itself are left out on purpose: the distribution patches them as long as it is supported, so the upstream end
// of life would mislead. Only vendor packages (Docker, Proxmox, Elastic, …) and Windows software are matched.
type pkgRule struct {
	prefix  string         // for the index query (package.name prefix); "" = exact names below
	names   []string       // exact package names
	re      *regexp.Regexp // must match the name; group 1 (if any) is the cycle
	product string
	vendor  string // version must contain this (packages from the vendor's repository, e.g. "pgdg")
	cycles  func(m []string, version string) []string
}

var mssqlYears = map[string]string{"2012": "11.0", "2014": "12.0", "2016": "13.0", "2017": "14.0", "2019": "15.0", "2022": "16.0", "2025": "17.0"}

var pkgRules = []pkgRule{
	{prefix: "Node.js", re: regexp.MustCompile(`^Node\.js$`), product: "nodejs"},
	{prefix: "Python 3", re: regexp.MustCompile(`^Python (\d+\.\d+)\.\d+`), product: "python"},
	{prefix: "Microsoft .NET Runtime", re: regexp.MustCompile(`^Microsoft \.NET Runtime - (\d+\.\d+)`), product: "dotnet"},
	{prefix: "Microsoft Windows Desktop Runtime", re: regexp.MustCompile(`^Microsoft Windows Desktop Runtime -? ?(\d+\.\d+)`), product: "dotnet"},
	{prefix: "Microsoft ASP.NET Core Runtime", re: regexp.MustCompile(`^Microsoft ASP\.NET Core Runtime - (\d+\.\d+)`), product: "dotnet"},
	{prefix: "PostgreSQL ", re: regexp.MustCompile(`^PostgreSQL (\d+)\b`), product: "postgresql"},
	{prefix: "PHP ", re: regexp.MustCompile(`^PHP (\d+\.\d+)`), product: "php"},
	{prefix: "MySQL Server ", re: regexp.MustCompile(`^MySQL Server (\d+\.\d+)`), product: "mysql"},
	{prefix: "Microsoft SQL Server 20", re: regexp.MustCompile(`^Microsoft SQL Server (20\d\d)(?: \(64-bit\))?$`), product: "mssqlserver",
		cycles: func(m []string, _ string) []string { return versionCycles(mssqlYears[m[1]]) }},
	{prefix: "Microsoft Exchange Server", re: regexp.MustCompile(`^Microsoft Exchange Server (20\d\d)`), product: "msexchange"},
	{prefix: "Microsoft Office", re: regexp.MustCompile(`^Microsoft Office .*\b(20\d\d)\b`), product: "office",
		cycles: func(m []string, _ string) []string {
			if strings.Contains(m[0], "LTSC") {
				return []string{m[1] + "-ltsc", m[1]}
			}
			return []string{m[1]}
		}},
	{prefix: "PowerShell 7", re: regexp.MustCompile(`^PowerShell 7`), product: "powershell"},
	{prefix: "Veeam Backup & Replication", re: regexp.MustCompile(`^Veeam Backup & Replication`), product: "veeam-backup-and-replication"},
	{prefix: "Eclipse Temurin", re: regexp.MustCompile(`^Eclipse Temurin (?:JDK|JRE) with Hotspot (\d+)`), product: "eclipse-temurin"},
	// vendor packages on Linux
	{names: []string{"docker-ce"}, product: "docker-engine"},
	{names: []string{"pve-manager"}, product: "proxmox-ve"},
	{names: []string{"proxmox-backup-server"}, product: "proxmox-backup-server"},
	{names: []string{"elasticsearch"}, product: "elasticsearch"},
	{names: []string{"kibana"}, product: "kibana"},
	{names: []string{"logstash"}, product: "logstash"},
	{names: []string{"mongodb-org-server"}, product: "mongodb"},
	{names: []string{"grafana", "grafana-enterprise"}, product: "grafana"},
	{names: []string{"influxdb", "influxdb2"}, product: "influxdb"},
	{names: []string{"gitlab-ce", "gitlab-ee"}, product: "gitlab"},
	{names: []string{"jenkins"}, product: "jenkins"},
	{names: []string{"zabbix-server-mysql", "zabbix-server-pgsql", "zabbix-agent", "zabbix-agent2"}, product: "zabbix"},
	{prefix: "postgresql-", re: regexp.MustCompile(`^postgresql-(\d+)$`), product: "postgresql", vendor: "pgdg"},
	{names: []string{"nodejs"}, product: "nodejs", vendor: "nodesource"},
}

// PackageQuery returns the name prefixes and exact names of the packages that can be matched (for the index query).
func PackageQuery() (prefixes, names []string) {
	for _, r := range pkgRules {
		if r.prefix != "" {
			prefixes = append(prefixes, r.prefix)
		}
		names = append(names, r.names...)
	}
	return prefixes, names
}

var versionRe = regexp.MustCompile(`^(?:\d+:)?(\d+)(?:\.(\d+))?`)

// versionCycles turns a version into cycle candidates: "8.0.27" → ["8.0", "8"]; an epoch ("5:") is ignored.
func versionCycles(v string) []string {
	m := versionRe.FindStringSubmatch(strings.TrimSpace(v))
	if m == nil {
		return nil
	}
	if m[2] == "" {
		return []string{m[1]}
	}
	return []string{m[1] + "." + m[2], m[1]}
}

// PackageCandidates returns the product and the cycle candidates of a package ("" if it is not tracked).
func PackageCandidates(name, version string) (string, []string) {
	name = strings.TrimSpace(name)
	for _, r := range pkgRules {
		var m []string
		if r.re != nil {
			if m = r.re.FindStringSubmatch(name); m == nil {
				continue
			}
		} else {
			found := false
			for _, n := range r.names {
				found = found || n == name
			}
			if !found {
				continue
			}
			m = []string{name}
		}
		if r.vendor != "" && !strings.Contains(version, r.vendor) {
			continue
		}
		switch {
		case r.cycles != nil:
			return r.product, r.cycles(m, version)
		case len(m) > 1:
			return r.product, versionCycles(m[1]) // "8.0" → 8.0, 8 (.NET cycles are named "8")
		default:
			return r.product, versionCycles(version)
		}
	}
	return "", nil
}

// OSInfo is an operating system as Wazuh's system inventory reports it.
type OSInfo struct {
	Name, Platform, Version, Major, Minor string
}

var winRe = regexp.MustCompile(`Windows (?:(Server) )?(\d+)`)
var winBuildRe = regexp.MustCompile(`^(\d+\.\d+\.\d+)`)

// OSLifecycle finds the support state of an operating system.
func (s *Store) OSLifecycle(o OSInfo, now time.Time) (Lifecycle, bool) {
	if s == nil {
		return Lifecycle{}, false
	}
	platform := strings.ToLower(strings.TrimSpace(o.Platform))
	if platform == "windows" || strings.Contains(o.Name, "Windows") {
		return s.windowsLifecycle(o, now)
	}
	product := osProducts[platform]
	if product == "" {
		return Lifecycle{}, false
	}
	if product == "centos" && strings.Contains(o.Name, "Stream") {
		product = "centos-stream"
	}
	var cycles []string
	if o.Major != "" {
		if o.Minor != "" {
			minor := o.Minor
			if product == "ubuntu" && len(minor) == 1 {
				minor = "0" + minor
			}
			cycles = append(cycles, o.Major+"."+minor)
		}
		cycles = append(cycles, o.Major)
	} else {
		cycles = versionCycles(o.Version)
	}
	return s.Lifecycle(product, cycles, now)
}

// windowsLifecycle: Windows 10/11 cycles are named like "11-25h2-w" (Home/Pro) or "11-25h2-e" (Enterprise/
// Education) and found by their build; servers by their year.
func (s *Store) windowsLifecycle(o OSInfo, now time.Time) (Lifecycle, bool) {
	m := winRe.FindStringSubmatch(o.Name)
	if m == nil {
		return Lifecycle{}, false
	}
	if m[1] != "" {
		return s.Lifecycle("windows-server", []string{m[2]}, now)
	}
	b := winBuildRe.FindStringSubmatch(o.Version)
	if b == nil {
		return Lifecycle{}, false
	}
	var suffixes []string
	switch {
	case strings.Contains(o.Name, "LTSC") && strings.Contains(o.Name, "IoT"):
		suffixes = []string{"-iot-lts", "-e-lts"}
	case strings.Contains(o.Name, "LTSC"):
		suffixes = []string{"-e-lts", "-iot-lts"}
	case strings.Contains(o.Name, "Enterprise") || strings.Contains(o.Name, "Education"):
		suffixes = []string{"-e"}
	default:
		suffixes = []string{"-w"}
	}
	s.mu.RLock()
	p, ok := s.eol["windows"]
	s.mu.RUnlock()
	if !ok {
		return Lifecycle{}, false
	}
	var same []string // cycles of this major version and build, e.g. 11-25h2-e, 11-25h2-w
	for _, r := range p.releases {
		if strings.HasPrefix(r.name, m[2]+"-") && r.latest == b[1] {
			same = append(same, r.name)
		}
	}
	for _, suf := range suffixes {
		for _, n := range same {
			if strings.HasSuffix(n, suf) && (strings.HasSuffix(suf, "-lts") || !strings.HasSuffix(n, "-lts")) {
				return s.Lifecycle("windows", []string{n}, now)
			}
		}
	}
	for _, n := range same {
		if !strings.Contains(n, "-e") && !strings.Contains(n, "-w") && !strings.Contains(n, "-iot") {
			return s.Lifecycle("windows", []string{n}, now) // e.g. 10-22h2 (one cycle for all editions)
		}
	}
	return Lifecycle{}, false
}

// Lifecycle returns the support state of the first cycle candidate the product knows.
func (s *Store) Lifecycle(product string, cycles []string, now time.Time) (Lifecycle, bool) {
	if s == nil {
		return Lifecycle{}, false
	}
	s.mu.RLock()
	p, ok := s.eol[product]
	s.mu.RUnlock()
	if !ok {
		return Lifecycle{}, false
	}
	for _, c := range cycles {
		for _, r := range p.releases {
			if !strings.EqualFold(r.name, c) {
				continue
			}
			l := Lifecycle{Product: product, ProductLabel: p.label, Cycle: r.name, CycleLabel: r.label, EOL: r.eol, Latest: r.latest, LTS: r.lts, Status: "supported"}
			if l.CycleLabel == "" {
				l.CycleLabel = r.name
			}
			if d, err := time.Parse("2006-01-02", r.eol); err == nil {
				today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
				days := int(d.Sub(today).Hours() / 24)
				l.DaysLeft = &days
				switch {
				case days <= 0:
					l.Status = "eol"
				case days <= SoonDays:
					l.Status = "soon"
				}
			}
			if r.isEOL {
				l.Status = "eol"
			}
			return l, true
		}
	}
	return Lifecycle{}, false
}

// eolWanted are the products kept from the data set (operating systems and the tracked software).
func eolWanted() map[string]bool {
	w := map[string]bool{"windows": true, "windows-server": true, "centos-stream": true}
	for _, p := range osProducts {
		w[p] = true
	}
	for _, r := range pkgRules {
		w[r.product] = true
	}
	return w
}

func (s *Store) loadEOL(ctx context.Context) (map[string]eolProduct, string, error) {
	body, err := s.get(ctx, s.EOLURL)
	if err != nil {
		return nil, "", fmt.Errorf("endoflife.date: %w", err)
	}
	defer body.Close()
	var doc struct {
		GeneratedAt string `json:"generated_at"`
		Result      []struct {
			Name     string `json:"name"`
			Label    string `json:"label"`
			Releases []struct {
				Name    string  `json:"name"`
				Label   string  `json:"label"`
				IsLTS   bool    `json:"isLts"`
				IsEOL   bool    `json:"isEol"`
				EOLFrom *string `json:"eolFrom"`
				Latest  *struct {
					Name string `json:"name"`
				} `json:"latest"`
			} `json:"releases"`
		} `json:"result"`
	}
	if err := json.NewDecoder(body).Decode(&doc); err != nil {
		return nil, "", fmt.Errorf("endoflife.date: %w", err)
	}
	want := eolWanted()
	out := map[string]eolProduct{}
	for _, p := range doc.Result {
		if !want[p.Name] {
			continue
		}
		ep := eolProduct{label: p.Label}
		for _, r := range p.Releases {
			er := eolRelease{name: r.Name, label: r.Label, isEOL: r.IsEOL, lts: r.IsLTS}
			if r.EOLFrom != nil {
				er.eol = *r.EOLFrom
			}
			if r.Latest != nil {
				er.latest = r.Latest.Name
			}
			ep.releases = append(ep.releases, er)
		}
		out[p.Name] = ep
	}
	if len(out) == 0 {
		return nil, "", fmt.Errorf("endoflife.date: no products in the data")
	}
	date := doc.GeneratedAt
	if len(date) > 10 {
		date = date[:10]
	}
	return out, date, nil
}
