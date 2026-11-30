// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

// Package alerting evaluates the alert rules, tracks alert state and triggers notifications.
package alerting

import (
	"context"
	"strings"
	"sync/atomic"
	"time"

	"ironwatch/internal/security"
	"ironwatch/internal/store"
	"ironwatch/internal/upstream"
)

// Source provides the data the rules evaluate (implemented by upstream.Client).
type Source interface {
	Query(ctx context.Context, query string) ([]upstream.Sample, error)
	Hosts(ctx context.Context) ([]upstream.Host, error)
	Status(ctx context.Context) []upstream.ComponentStatus
}

// Rule kinds (built-in; stored in alert_rules).
const (
	KindHostDown          = "host_down"
	KindCPUHigh           = "cpu_high"
	KindMemoryHigh        = "memory_high"
	KindDiskFull          = "disk_full"
	KindDiskCritical      = "disk_critical"
	KindPlatformComponent = "platform_component"
	KindDeviceDown        = "device_down"
	KindCheckFailed       = "check_failed"
	KindCertExpiry        = "cert_expiry"
	KindDatabaseDown      = "database_down"
	KindContainerDown     = "container_down"
	// KindSecurityEvent: Wazuh security events with at least the threshold level in the last 10 minutes.
	KindSecurityEvent = "security_event"
	// KindRedisMemory: a Redis instance uses more than the threshold (percent) of its maxmemory.
	KindRedisMemory = "redis_memory"
	// KindRedisPersist: a Redis instance failed to write its RDB snapshot or AOF.
	KindRedisPersist = "redis_persistence"
)

// KindVulnExploited: a system has a vulnerability that is exploited in the wild (CISA KEV).
const KindVulnExploited = "vuln_exploited"

// KindSoftwareEOL: the operating system or tracked software of a system is (nearly) out of vendor support.
const KindSoftwareEOL = "software_eol"

// EOLHit is a product release on a system with its days until end of support (negative = ended).
type EOLHit struct {
	AgentID, Agent, Subject string
	DaysLeft                float64
}

// LifecycleSource lists product releases with an announced end of support per system.
type LifecycleSource interface {
	EndOfLife(ctx context.Context) ([]EOLHit, error)
}

// ExploitedSource lists exploited vulnerabilities per system (security module plus threat intelligence).
type ExploitedSource interface {
	ExploitedVulns(ctx context.Context) ([]security.AgentCVE, error)
}

// AgentDirectory lists the Wazuh agents with their groups, to tie security findings to tenants (implemented by
// the platform when the module is installed). Without it findings are mapped by unique host names only.
type AgentDirectory interface {
	WazuhAgents(ctx context.Context) ([]security.Agent, error)
}

// agentLocator returns where findings of a Wazuh agent belong: the system of the agent's tenant (see
// security.Binding) with the agent's name, or – without such a system – just the tenant. ok is false for agents
// that belong to no tenant (platform alerts).
func agentLocator(ctx context.Context, src Source, hosts []store.HostRecord) (func(agentID, name string) (store.HostRecord, bool), error) {
	var agents []security.Agent
	if d, ok := src.(AgentDirectory); ok {
		var err error
		if agents, err = d.WazuhAgents(ctx); err != nil {
			return nil, err
		}
	}
	hostTenants := map[string][]string{}
	byKey := map[string]store.HostRecord{}
	for _, h := range hosts {
		l := strings.ToLower(h.Host)
		hostTenants[l] = append(hostTenants[l], h.Tenant)
		byKey[h.Tenant+"|"+l] = h
	}
	bind := security.Bind(agents, hostTenants)
	return func(agentID, name string) (store.HostRecord, bool) {
		t := bind.TenantOf(agentID, name)
		if t == "" {
			return store.HostRecord{}, false
		}
		if h, ok := byKey[t+"|"+strings.ToLower(name)]; ok {
			return h, true
		}
		return store.HostRecord{Tenant: t, Host: name}, true
	}, nil
}

// SecuritySource provides Wazuh security events (implemented by the platform when the module is installed).
type SecuritySource interface {
	SecurityEvents(ctx context.Context, minLevel int, since time.Time) ([]security.RuleHits, error)
}

// securityWindow: an event keeps its alert open this long; a new one keeps it firing.
const securityWindow = 10 * time.Minute

// IsEventKind reports whether alerts of a rule stand for single events rather than a lasting state: they close
// silently when the event leaves its time window, without a "resolved" message.
func IsEventKind(kind string) bool { return kind == KindSecurityEvent }

// inventoryResolveDelay: vulnerabilities and end of support come from scan results that can be missing for a
// moment (e.g. while Wazuh rebuilds its vulnerability index); such alerts resolve only after this time without them.
const inventoryResolveDelay = 30 * time.Minute

// ResolveDelay is how long a condition must be gone before its alert is resolved.
func ResolveDelay(kind string) time.Duration {
	if kind == KindVulnExploited || kind == KindSoftwareEOL || kind == KindImageVuln || kind == KindFirmwareVuln || kind == KindNetworkVuln {
		return inventoryResolveDelay
	}
	if kind == KindExtensionUpdate {
		return extensionUpdateResolveDelay
	}
	if kind == KindUnknownDevice {
		return unknownDeviceResolveDelay
	}
	return 0
}

// Unit of a rule's threshold, shown in the UI ("" = the rule has no threshold).
func Unit(kind string) string {
	if r, ok := ExtensionRule(kind); ok {
		return r.Unit
	}
	if IsLogRule(kind) {
		return "" // a number of log entries
	}
	if IsBaselineKind(kind) {
		return UnitFactor
	}
	switch kind {
	case KindHostDown:
		return "min"
	case KindSecurityEvent:
		return "level"
	case KindCertExpiry, KindSoftwareEOL, KindHyperVCheckpoint:
		return "d"
	case KindDiskTemperature:
		return UnitCelsius
	case KindADReplication:
		return UnitCount
	case KindPlatformComponent, KindDeviceDown, KindCheckFailed, KindDatabaseDown, KindContainerDown, KindVulnExploited, KindImageVuln, KindFirmwareVuln, KindNetworkVuln, KindServiceDown,
		KindRedisPersist, KindProxyBackendDown, KindProxyServerDown, KindDiskSMART, KindDiskSectors, KindRAIDDegraded, KindRAIDRebuild,
		KindADSysvol, KindDHCPFailover, KindHyperVReplication, KindVMHeartbeat, KindRoleQuery, KindExtensionUpdate, KindUnknownDevice:
		return ""
	}
	return "%"
}

// PlatformTenant labels alerts about Ironwatch's own components.
const PlatformTenant = "platform"

// Usage queries (percent per host, or per host and mount); also used by the dashboard views.
const (
	// Containers (LXC) report their own CPU time from the root cgroup (the node values are the host's).
	CPUQuery = `100 * max by (tenant, site, host) (rate(ironwatch_container_cpu_seconds_total[5m]))
    / count by (tenant, site, host) (node_cpu_seconds_total{mode="idle"})
  or 100 * (1 - avg by (tenant, site, host) (rate(node_cpu_seconds_total{mode="idle"}[5m])))
  or 100 * (1 - avg by (tenant, site, host) (rate(windows_cpu_time_total{mode="idle"}[5m])))`

	MemoryQuery = `100 * (1 - max by (tenant, site, host) (node_memory_MemAvailable_bytes) / max by (tenant, site, host) (node_memory_MemTotal_bytes))
  or 100 * (1 - max by (tenant, site, host) (windows_memory_available_bytes) / max by (tenant, site, host) (windows_memory_physical_total_bytes))`

	DiskQuery = `max by (tenant, site, host, mount) (label_replace(
    100 * (1 - node_filesystem_avail_bytes{fstype!~"tmpfs|devtmpfs|overlay|squashfs|ramfs|iso9660|nsfs|proc|sysfs|cgroup2?|autofs|fuse\\..*",mountpoint!~"/etc/.+"}
             / node_filesystem_size_bytes),
    "mount", "$1", "mountpoint", "(.*)"))
  or max by (tenant, site, host, mount) (label_replace(
    100 * (1 - windows_logical_disk_free_bytes{volume!~"HarddiskVolume.*"} / windows_logical_disk_size_bytes),
    "mount", "$1", "volume", "(.*)"))`

	// SNMP devices are scraped by collectors; up == 0 means the device did not answer.
	deviceQuery = `min by (tenant, site, host) (up{os="network"})`

	checkQuery = `min by (tenant, check, target) (probe_success{check!=""})`

	certQuery = `min by (tenant, check, target) ((probe_ssl_earliest_cert_expiry{check!=""} - time()) / 86400)`

	databaseQuery = `min by (tenant, site, host, instance) (mssql_up or mysql_up or pg_up or redis_up or mongodb_up)`

	// Redis (agent module "redis"): memory used in percent of maxmemory (instances without a limit are left out:
	// they grow until the system's memory is full, which memory_high reports).
	redisMemoryQuery = `max by (tenant, site, host, instance) (100 * redis_memory_used_bytes / (redis_memory_max_bytes > 0))`

	// Redis: the last RDB snapshot (BGSAVE) or AOF write/rewrite failed (value 0); writes may be refused
	// (stop-writes-on-bgsave-error) and a restart loses data. AOF metrics are 1 while AOF is off.
	redisPersistenceQuery = `min by (tenant, site, host, instance) (
    {__name__=~"redis_rdb_last_bgsave_status|redis_aof_last_write_status|redis_aof_last_bgrewrite_status"})`

	// Docker containers (agent module "docker") that ran for at least 15 minutes within the last
	// 24 hours and are gone now (value 0). Short-lived one-off containers do not count; a removed
	// container is reported until the 24 hours have passed.
	containerQuery = `min by (tenant, site, host, name) (
    last_over_time(container_last_seen{name!=""}[24h]) * 0
      and on (tenant, host, name) (count_over_time(container_last_seen{name!=""}[24h]) > 30)
      unless on (tenant, host, name) container_last_seen{name!=""})`
)

// queryRule describes a rule evaluated with one PromQL query.
type queryRule struct {
	query   string
	subject string // label used as alert subject
	breach  func(value, threshold float64) bool
}

var queryRules = map[string]queryRule{
	KindCPUHigh:       {query: CPUQuery, breach: above},
	KindMemoryHigh:    {query: MemoryQuery, breach: above},
	KindDiskFull:      {query: DiskQuery, subject: "mount", breach: above},
	KindDiskCritical:  {query: DiskQuery, subject: "mount", breach: above},
	KindDeviceDown:    {query: deviceQuery, breach: down},
	KindCheckFailed:   {query: checkQuery, subject: "check", breach: down},
	KindCertExpiry:    {query: certQuery, subject: "check", breach: func(v, t float64) bool { return v < t }},
	KindDatabaseDown:  {query: databaseQuery, subject: "instance", breach: down},
	KindContainerDown: {query: containerQuery, subject: "name", breach: down},
	KindRedisMemory:   {query: redisMemoryQuery, subject: "instance", breach: above},
	KindRedisPersist:  {query: redisPersistenceQuery, subject: "instance", breach: down},
	// reverse proxies (proxy.go)
	KindProxyBackendDown: {query: proxyBackendQuery, subject: "backend", breach: down},
	KindProxyServerDown:  {query: proxyServerQuery, subject: "server", breach: down},
	// disk and RAID health (disk.go)
	KindDiskSMART:       {query: diskSMARTQuery, subject: "device", breach: above},
	KindDiskSectors:     {query: diskSectorsQuery, subject: "device", breach: above},
	KindDiskWear:        {query: diskWearQuery, subject: "device", breach: above},
	KindDiskTemperature: {query: diskTemperatureQuery, subject: "device", breach: above},
	KindRAIDDegraded:    {query: raidDegradedQuery, subject: "array", breach: above},
	KindRAIDRebuild:     {query: raidRebuildQuery, subject: "array", breach: above},
	// Windows server roles (serverroles.go)
	KindADReplication:     {query: adReplicationQuery, subject: "partner", breach: above},
	KindDHCPScopeFull:     {query: dhcpScopeQuery, subject: "scope", breach: above},
	KindHyperVReplication: {query: hypervReplicationQuery, subject: "vm", breach: above},
	KindVMHeartbeat:       {query: vmHeartbeatQuery, subject: "vm", breach: down},
	KindHyperVCheckpoint:  {query: hypervCheckpointQuery, subject: "vm", breach: above},
	KindADSysvol:          {query: adSysvolQuery, breach: down},
	KindDHCPFailover:      {query: dhcpFailoverQuery, subject: "relationship", breach: down},
	KindRoleQuery:         {query: roleQueryQuery, subject: "role", breach: down},
}

func above(v, t float64) bool { return v > t }
func down(v, _ float64) bool  { return v < 1 }

// Violation is one object currently breaking a rule.
type Violation struct {
	Tenant, Site, Host, Subject string
	Value                       float64
	Details                     string   // extra lines for notifications (log rules: matching lines)
	Baseline                    *float64 // baseline rules: the usual value at this time
}

func (v Violation) fingerprint(kind string) string {
	return kind + "|" + v.Tenant + "|" + v.Host + "|" + v.Subject
}

// violations evaluates one rule. hosts is the host registry (for host_down).
func violations(ctx context.Context, src Source, r store.Rule, hosts []store.HostRecord, now time.Time) ([]Violation, error) {
	switch r.Kind {
	case KindHostDown:
		var out []Violation
		for _, h := range hosts {
			down := now.Sub(h.LastSeen).Minutes()
			if down > r.Threshold {
				out = append(out, Violation{Tenant: h.Tenant, Site: h.Site, Host: h.Host, Value: down})
			}
		}
		return out, nil

	case KindSecurityEvent:
		sec, ok := src.(SecuritySource)
		if !ok {
			return nil, nil
		}
		hits, err := sec.SecurityEvents(ctx, int(r.Threshold), now.Add(-securityWindow))
		if err != nil {
			return nil, err
		}
		locate, err := agentLocator(ctx, src, hosts)
		if err != nil {
			return nil, err
		}
		var out []Violation
		for _, h := range hits {
			v := Violation{Tenant: PlatformTenant, Host: h.Agent, Subject: h.Description, Value: float64(h.Level)}
			if rec, ok := locate(h.AgentID, h.Agent); ok {
				v.Tenant, v.Site, v.Host = rec.Tenant, rec.Site, rec.Host
			}
			if v.Subject == "" {
				v.Subject = "rule " + h.RuleID
			}
			out = append(out, v)
		}
		return out, nil

	case KindSoftwareEOL:
		lc, ok := src.(LifecycleSource)
		if !ok {
			return nil, nil
		}
		hits, err := lc.EndOfLife(ctx)
		if err != nil {
			return nil, err
		}
		locate, err := agentLocator(ctx, src, hosts)
		if err != nil {
			return nil, err
		}
		var out []Violation
		for _, h := range hits {
			if h.DaysLeft >= r.Threshold {
				continue
			}
			v := Violation{Tenant: PlatformTenant, Host: h.Agent, Subject: h.Subject, Value: max(h.DaysLeft, 0)}
			if rec, ok := locate(h.AgentID, h.Agent); ok {
				v.Tenant, v.Site, v.Host = rec.Tenant, rec.Site, rec.Host
			}
			out = append(out, v)
		}
		return out, nil

	case KindVulnExploited:
		ex, ok := src.(ExploitedSource)
		if !ok {
			return nil, nil
		}
		hits, err := ex.ExploitedVulns(ctx)
		if err != nil {
			return nil, err
		}
		locate, err := agentLocator(ctx, src, hosts)
		if err != nil {
			return nil, err
		}
		var out []Violation
		for _, h := range hits {
			v := Violation{Tenant: PlatformTenant, Host: h.Agent, Subject: h.CVE, Value: h.Score}
			if rec, ok := locate(h.AgentID, h.Agent); ok {
				v.Tenant, v.Site, v.Host = rec.Tenant, rec.Site, rec.Host
			}
			out = append(out, v)
		}
		return out, nil

	case KindImageVuln:
		return imageViolations(ctx, src, hosts)

	case KindFirmwareVuln:
		return firmwareViolations(ctx, src, hosts)

	case KindNetworkVuln:
		return networkViolations(ctx, src, hosts)

	case KindWebErrors:
		return webErrorViolations(ctx, src, r, hosts, now)

	case KindCPUUnusual, KindMemoryUnusual, KindDiskIOUnusual, KindNetworkUnusual, KindCheckLatencyUnusual:
		return baselineViolations(ctx, src, r, now)

	case KindExtensionUpdate:
		return extensionUpdateViolations(ctx, src)

	case KindUnknownDevice:
		return unknownDeviceViolations(ctx, src, hosts)

	case KindPlatformComponent:
		var out []Violation
		for _, c := range src.Status(ctx) {
			if c.State == upstream.StateDown {
				out = append(out, Violation{Tenant: PlatformTenant, Subject: c.ID, Value: 1})
			}
		}
		return out, nil

	}
	qr, ok := queryRules[r.Kind]
	if !ok {
		ext, found := ExtensionRule(r.Kind)
		if !found {
			return nil, nil // rule of a removed or disabled extension: open alerts get resolved
		}
		qr = queryRule{query: ext.Query, subject: ext.Subject, breach: above}
		if !ext.Above {
			qr.breach = func(v, t float64) bool { return v < t }
		}
	}
	samples, err := src.Query(ctx, qr.query)
	if err != nil {
		return nil, err
	}
	var out []Violation
	for _, s := range samples {
		if qr.breach(s.Value, r.Threshold) {
			out = append(out, Violation{
				Tenant: s.Labels["tenant"], Site: s.Labels["site"], Host: s.Labels["host"],
				Subject: s.Labels[qr.subject], Value: s.Value,
			})
		}
	}
	return out, nil
}

// ExtRule is an alert rule defined by an installed extension (kind "ext.<id>.<alert>").
type ExtRule struct {
	Query   string
	Subject string
	Above   bool
	Unit    string
	Name    map[string]string // per language
	Message map[string]string // per language; {host}, {subject}, {value}
}

var extRules atomic.Pointer[map[string]ExtRule]

// SetExtensionRules replaces the rules of all enabled extensions.
func SetExtensionRules(rules map[string]ExtRule) { extRules.Store(&rules) }

// ExtensionRule returns the extension rule of kind, if any.
func ExtensionRule(kind string) (ExtRule, bool) {
	if !strings.HasPrefix(kind, "ext.") {
		return ExtRule{}, false
	}
	m := extRules.Load()
	if m == nil {
		return ExtRule{}, false
	}
	r, ok := (*m)[kind]
	return r, ok
}
