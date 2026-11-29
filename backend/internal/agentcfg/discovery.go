// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package agentcfg

import (
	"encoding/json"
	"slices"
	"strings"

	"ironwatch/internal/store"
)

// DetectedService is something the agent's updater can detect on its system and the module that monitors it.
type DetectedService struct {
	Key    string   `json:"key"`
	Module string   `json:"module"`
	OS     string   `json:"os,omitempty"`    // only on this OS ("" = both)
	Paths  []string `json:"paths,omitempty"` // log files (ModLogFiles)
	// DefaultDSN connects without a password: the database trusts the local agent user (peer/unix_socket auth),
	// which one command on the server allows (shown in the UI).
	DefaultDSN string `json:"defaultDsn,omitempty"`
}

// Services an agent may report (key → service), in UI order.
var Services = []DetectedService{
	{Key: "docker", Module: ModDocker, OS: "linux"},
	{Key: "postgres", Module: ModPostgres, DefaultDSN: "postgresql:///postgres?host=/var/run/postgresql&sslmode=disable"},
	{Key: "mysql", Module: ModMySQL},
	{Key: "redis", Module: ModRedis},
	{Key: "mongodb", Module: ModMongoDB},
	{Key: "mssql", Module: ModMSSQL, OS: "windows"},
	{Key: "iis", Module: ModIIS, OS: "windows"},
	// web servers: logs (access statistics from the access logs) and, for Apache, its status page
	{Key: "nginx", Module: ModNginx, OS: "linux", Paths: []string{"/var/log/nginx/*.log"}},
	{Key: "apache", Module: ModApache, OS: "linux", Paths: []string{"/var/log/apache2/*.log"}},
	{Key: "httpd", Module: ModApache, OS: "linux", Paths: []string{"/var/log/httpd/*log"}},
	// reverse proxies: their own metrics endpoint (DefaultProxyMetricsURL; the endpoint must be enabled, see manual)
	{Key: "haproxy", Module: ModHAProxy, OS: "linux"},
	{Key: "traefik", Module: ModTraefik, OS: "linux"},
	{Key: "caddy", Module: ModCaddy, OS: "linux"},
	// disks and RAID: smartctl, software RAID arrays or ZFS pools (Linux), physical disks or Storage Spaces (Windows)
	{Key: "disks", Module: ModDiskHealth},
	// container image scanning: trivy installed next to Docker (Ironwatch never installs it)
	{Key: "trivy", Module: ModImageScan, OS: "linux"},
	// Windows server roles: reported when the role's service exists (NTDS, DNS, DHCPServer, vmms)
	{Key: "adds", Module: ModADDS, OS: "windows"},
	{Key: "windns", Module: ModWinDNS, OS: "windows"},
	{Key: "windhcp", Module: ModWinDHCP, OS: "windows"},
	{Key: "hyperv", Module: ModHyperV, OS: "windows"},
}

// FlagDockerAccess: the agent may read the Docker socket (installed with IRONWATCH_DOCKER=1).
const FlagDockerAccess = "docker-access"

// LookupService returns the service with this key.
func LookupService(key string) (DetectedService, bool) {
	i := slices.IndexFunc(Services, func(s DetectedService) bool { return s.Key == key })
	if i < 0 {
		return DetectedService{}, false
	}
	return Services[i], true
}

// ParseFound reads the comma-separated list the updater sends; unknown entries are ignored.
func ParseFound(raw string) []string {
	out := []string{}
	for _, f := range strings.Split(raw, ",") {
		f = strings.TrimSpace(f)
		if _, ok := LookupService(f); (ok || f == FlagDockerAccess) && !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	slices.Sort(out)
	return out
}

// Suggestion is a detected service that is not monitored yet.
type Suggestion struct {
	DetectedService
	// NeedsAccess: Docker without access for the agent – the install command must be run again with
	// IRONWATCH_DOCKER=1 (membership in the docker group equals root access, so it is never granted remotely).
	NeedsAccess bool `json:"needsAccess,omitempty"`
	// NeedsDSN: the database needs a connection (DefaultDSN works after one command on the server).
	NeedsDSN bool `json:"needsDsn,omitempty"`
}

// Suggestions lists the detected services of an agent that no module covers yet.
func Suggestions(a store.Agent, covered []Module) []Suggestion {
	out := []Suggestion{}
	for _, svc := range Services { // in UI order
		if !slices.Contains(a.Discovered, svc.Key) || (svc.OS != "" && svc.OS != a.OS) || Covers(covered, svc) {
			continue
		}
		s := Suggestion{DetectedService: svc, NeedsDSN: NeedsSecret(svc.Module)}
		if svc.Key == "docker" && !slices.Contains(a.Discovered, FlagDockerAccess) {
			s.NeedsAccess = true
		}
		if a.OS != "linux" {
			s.DefaultDSN = "" // peer / unix_socket authentication only on Linux
		}
		out = append(out, s)
	}
	return out
}

// Covers reports whether the modules already monitor a service.
func Covers(mods []Module, svc DetectedService) bool {
	for _, m := range mods {
		if m.Type != svc.Module {
			continue
		}
		if svc.Module != ModLogFiles {
			return true
		}
		if len(svc.Paths) > 0 && !slices.ContainsFunc(svc.Paths, func(p string) bool { return !slices.Contains(m.Paths, p) }) {
			return true
		}
	}
	return false
}

// CoveredModules returns the modules of all profiles that apply to the agent (without secrets).
func CoveredModules(profiles []store.Profile, tenantSlugs map[int64]string, a store.Agent) []Module {
	var out []Module
	for _, p := range profiles {
		var slug *string
		if p.TenantID != nil {
			sl := tenantSlugs[*p.TenantID]
			slug = &sl
		}
		if !ProfileMatches(p, slug, a) {
			continue
		}
		var mods []Module
		if json.Unmarshal(p.Modules, &mods) == nil {
			out = append(out, mods...)
		}
	}
	return out
}
