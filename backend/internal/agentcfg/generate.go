// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

// Package agentcfg generates the Grafana Alloy configuration each agent fetches
// from the core (remotecfg) and serves it via the alloy-remote-config API.
package agentcfg

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"ironwatch/internal/logproc"
)

// Kinds of agents.
const (
	KindServer    = "server"    // Windows/Linux server with Alloy installed as a service
	KindCollector = "collector" // site collector container (SNMP, syslog, checks)
	KindCentral   = "central"   // collector inside the Ironwatch stack
)

// Module types that can be assigned to servers via profiles.
const (
	ModLogFiles = "logfiles"
	ModIIS      = "iis"
	ModMSSQL    = "mssql"
	ModMySQL    = "mysql"
	ModPostgres = "postgres"
	// ModPrometheus scrapes any Prometheus metrics endpoint on or near the server
	// (Secret["dsn"] holds the URL, which may contain credentials).
	ModPrometheus = "prometheus"
	// ModDocker collects state, resource usage and logs of all Docker containers (Linux only;
	// the alloy user needs access to the Docker socket).
	ModDocker = "docker"
	// ModApache reads Apache's status page (mod_status; Secret["dsn"] optionally replaces DefaultApacheStatusURL)
	// and its log files; access log lines are split into fields for the access statistics.
	ModApache = "apache"
	// ModNginx reads nginx's log files like ModApache. nginx's stub_status page has no Prometheus format:
	// Secret["dsn"] may name the metrics of a local nginx-prometheus-exporter that reads it.
	ModNginx = "nginx"
	// ModRedis reads a Redis (or Valkey) server's INFO; Secret["dsn"] is redis://[user:password@]host:port
	// (see RedisConnection).
	ModRedis = "redis"
	// ModMongoDB reads a MongoDB server's status; Secret["dsn"] is a mongodb:// connection string.
	ModMongoDB = "mongodb"
	// ModHAProxy, ModTraefik and ModCaddy read the Prometheus metrics the reverse proxy exposes itself
	// (Secret["dsn"] optionally replaces DefaultProxyMetricsURL); their series carry the WebServerLabel.
	ModHAProxy = "haproxy"
	ModTraefik = "traefik"
	ModCaddy   = "caddy"
	// ModDiskHealth reads disk and RAID health: SMART, Linux software RAID and ZFS pools on Linux, physical disks and
	// Storage Spaces on Windows. A root/SYSTEM helper of the installer collects the values (the agent has no access to
	// the disks) into DiskHealthDir, which the host exporter's textfile collector reads.
	ModDiskHealth = "diskhealth"
	// Windows server roles: Active Directory domain controller, DNS server, DHCP server and Hyper-V host. The SYSTEM
	// task "Ironwatch server roles" of the installer queries the roles named in the configuration (ServerRolesMarker,
	// strictly read-only) and writes the values into ServerRolesDir, which the host exporter's textfile collector reads.
	ModADDS    = "adds"
	ModWinDNS  = "windns"
	ModWinDHCP = "windhcp"
	ModHyperV  = "hyperv"
	// ModImageScan scans the local Docker images with Trivy for known vulnerabilities and records their software
	// bill of materials (Linux only). The root helper "image-scan" of the installer runs only while the configuration
	// names the module (ImageScanMarker) and only if trivy is installed on the system; Ironwatch never installs it.
	ModImageScan = "imagescan"
)

// ImageScanMarker starts the comment line of the configuration that switches on the image scan helper
// ("// ironwatch-imagescan: 24h" – unchanged images are scanned again after this many hours).
const ImageScanMarker = "// ironwatch-imagescan:"

// Rescan interval of unchanged images (Module.ScanHours): default and bounds. New or changed images (another
// image ID) are scanned within the hour regardless.
const (
	DefaultScanHours = 24
	MinScanHours     = 1
	MaxScanHours     = 24 * 7
)

// ScanHoursOrDefault returns the rescan interval of an image scan module (the default if unset or out of bounds).
func (m Module) ScanHoursOrDefault() int {
	if m.ScanHours < MinScanHours || m.ScanHours > MaxScanHours {
		return DefaultScanHours
	}
	return m.ScanHours
}

// ServerRolesDir is where the scheduled task "Ironwatch server roles" writes its values (Windows).
const ServerRolesDir = "C:/ProgramData/Ironwatch/roles"

// ServerRolesMarker starts the comment line of the configuration that names the assigned Windows server roles
// ("// ironwatch-roles: adds windns"); the scheduled task queries only these.
const ServerRolesMarker = "// ironwatch-roles:"

// IsServerRole reports whether a module type is a Windows server role (Windows only).
func IsServerRole(typ string) bool {
	return typ == ModADDS || typ == ModWinDNS || typ == ModWinDHCP || typ == ModHyperV
}

// DiskHealthDir is where the installers' disk health helper writes its values, per OS. The helpers only collect
// while the agent's configuration names this directory.
var DiskHealthDir = map[string]string{
	"linux":   "/var/lib/ironwatch/textfile",
	"windows": "C:/ProgramData/Ironwatch/textfile",
}

// ModuleTypes lists all module types (UI order).
var ModuleTypes = []string{ModLogFiles, ModIIS, ModMSSQL, ModMySQL, ModPostgres, ModRedis, ModMongoDB, ModPrometheus, ModDocker, ModApache, ModNginx,
	ModHAProxy, ModTraefik, ModCaddy, ModDiskHealth, ModImageScan, ModADDS, ModWinDNS, ModWinDHCP, ModHyperV}

// DefaultProxyMetricsURL is where each reverse proxy serves its metrics when set up as in the manual:
// HAProxy on its own stats frontend, Traefik on its "traefik" entry point, Caddy on its admin endpoint.
var DefaultProxyMetricsURL = map[string]string{
	ModHAProxy: "http://127.0.0.1:8405/metrics",
	ModTraefik: "http://127.0.0.1:8080/metrics",
	ModCaddy:   "http://127.0.0.1:2019/metrics",
}

// IsProxy reports whether a module type reads the built-in Prometheus metrics of a reverse proxy.
func IsProxy(typ string) bool { return typ == ModHAProxy || typ == ModTraefik || typ == ModCaddy }

// ProxyMetricsURL returns the metrics URL of a reverse proxy module: raw, or the product's default if raw is empty.
func ProxyMetricsURL(typ, raw string) string {
	if raw = strings.TrimSpace(raw); raw != "" {
		return raw
	}
	return DefaultProxyMetricsURL[typ]
}

// DefaultApacheStatusURL is Apache's status page as Debian and Ubuntu enable it (only for local requests).
const DefaultApacheStatusURL = "http://127.0.0.1/server-status?auto"

// WebServerLabel marks the log lines of a web server module (value: apache or nginx) and the metrics of a reverse
// proxy module (haproxy, traefik or caddy).
const WebServerLabel = "webserver"

// IsWebServer reports whether a module type reads a web server's logs.
func IsWebServer(typ string) bool { return typ == ModApache || typ == ModNginx }

// OptionalSecret reports whether a module type may have a URL (Secret["dsn"]) without requiring one.
func OptionalSecret(typ string) bool { return IsWebServer(typ) || IsProxy(typ) }

// Module is one monitoring module; Secret holds its decrypted credentials.
type Module struct {
	Key   string   `json:"key"`
	Type  string   `json:"type"`
	Label string   `json:"label,omitempty"`
	Paths []string `json:"paths,omitempty"`
	// ScanHours: rescan interval of unchanged images (ModImageScan; 0 = DefaultScanHours)
	ScanHours int               `json:"scanHours,omitempty"`
	Secret    map[string]string `json:"-"`
}

// NeedsSecret reports whether a module type requires a connection string.
func NeedsSecret(typ string) bool {
	return typ == ModMSSQL || typ == ModMySQL || typ == ModPostgres || typ == ModRedis || typ == ModMongoDB || typ == ModPrometheus
}

// redisSchemes are the URL schemes the Redis exporter connects with (rediss/valkeys: TLS).
var redisSchemes = []string{"redis", "rediss", "valkey", "valkeys"}

var errRedisDSN = fmt.Errorf("redis://[user:password@]host:port required")

// RedisConnection splits a Redis connection into the exporter's address and the credentials, which Alloy keeps
// as secrets: "redis://user:password@host:6379" → "redis://host:6379", "user", "password". A plain "host:port"
// connects without a password. A user without a password ("redis://user@host") is refused.
func RedisConnection(raw string) (addr, user, password string, err error) {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "://") {
		if raw == "" || strings.ContainsAny(raw, "@/ \"\n") {
			return "", "", "", errRedisDSN
		}
		return raw, "", "", nil
	}
	u, perr := url.Parse(raw)
	if perr != nil || !slices.Contains(redisSchemes, u.Scheme) || u.Host == "" {
		return "", "", "", errRedisDSN
	}
	if u.User != nil {
		user = u.User.Username()
		password, _ = u.User.Password()
		if password == "" {
			return "", "", "", fmt.Errorf("password missing: redis://user:password@host:port")
		}
	}
	return u.Scheme + "://" + u.Host, user, password, nil
}

// ValidateDSN checks the connection of module types whose format Ironwatch knows (nil for the others: their
// exporter reports a wrong connection itself).
func ValidateDSN(typ, dsn string) error {
	switch typ {
	case ModRedis:
		_, _, _, err := RedisConnection(dsn)
		return err
	case ModMongoDB:
		if !strings.HasPrefix(dsn, "mongodb://") && !strings.HasPrefix(dsn, "mongodb+srv://") {
			return fmt.Errorf("mongodb://user:password@host:27017/admin required")
		}
	}
	return nil
}

// PrometheusTarget turns a metrics URL into an Alloy scrape block (credentials in the URL become basic auth).
func PrometheusTarget(name, instance, raw string) (string, error) {
	return prometheusTarget(name, instance, raw, nil)
}

// prometheusTarget is PrometheusTarget with further labels on every series of the target.
func prometheusTarget(name, instance, raw string, labels map[string]string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("http(s) URL required")
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/metrics"
	}
	target := []string{
		q("__address__") + " = " + q(u.Host),
		q("__scheme__") + " = " + q(u.Scheme),
		q("__metrics_path__") + " = " + q(path),
		q("instance") + " = " + q(instance),
	}
	lk := make([]string, 0, len(labels))
	for k := range labels {
		lk = append(lk, k)
	}
	sort.Strings(lk)
	for _, k := range lk {
		target = append(target, q(k)+" = "+q(labels[k]))
	}
	params := u.Query()
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		target = append(target, q("__param_"+k)+" = "+q(params.Get(k)))
	}
	auth := ""
	if u.User != nil {
		pw, _ := u.User.Password()
		auth = fmt.Sprintf("\n  basic_auth {\n    username = %s\n    password = %s\n  }", q(u.User.Username()), q(pw))
	}
	return fmt.Sprintf(`prometheus.scrape %s {
  targets         = [{%s}]
  scrape_interval = "60s"
  forward_to      = [prometheus.remote_write.ironwatch.receiver]%s
}

`, q(name), strings.Join(target, ", "), auth), nil
}

// Device is an SNMP device polled by a collector.
type Device struct {
	Name, Address, Tenant, Site, Modules string
	SNMP                                 SNMPAuth
}

// SNMPAuth holds decrypted SNMP credentials.
type SNMPAuth struct {
	Version      string `json:"version"` // "2c" or "3"
	Community    string `json:"community,omitempty"`
	Username     string `json:"username,omitempty"`
	AuthProtocol string `json:"authProtocol,omitempty"` // SHA, SHA256, …
	AuthPassword string `json:"authPassword,omitempty"`
	PrivProtocol string `json:"privProtocol,omitempty"` // AES, AES256, …
	PrivPassword string `json:"privPassword,omitempty"`
}

// SyslogCollectorLabel names the site collector that received a syslog line (lines of the central
// collector have none).
const SyslogCollectorLabel = "collector"

// SyslogHost maps a sender address to a system name (see Target.SyslogHosts).
type SyslogHost struct {
	Name, Address, Tenant string
}

// Check is a synthetic check (website, TCP port, ping).
type Check struct {
	Name, Tenant, Type, Target string
}

// Target describes the agent the configuration is generated for.
type Target struct {
	Kind    string
	AgentID string
	OS      string // linux | windows (servers)
	Site    string
	// Container is set for Linux servers that run in a container (LXC …), as reported by the installer.
	Container bool
	// Ingest endpoints: the gateway for remote agents, VictoriaMetrics/Logs for the central collector.
	MetricsURL string
	LogsURL    string
	Token      string // bearer token for the gateway (empty for the central collector)
	// Central collector: basic auth towards VictoriaMetrics/VictoriaLogs with passwords read from files
	BasicAuthUser       string
	MetricsPasswordFile string
	LogsPasswordFile    string

	Modules []Module
	Devices []Device
	Checks  []Check
	// SyslogHosts are instances of extension packages (network devices) whose syslog
	// lines get the instance name as host, like Devices.
	SyslogHosts []SyslogHost
	// SyslogDefaultTenant (central collector only) is the tenant of syslog lines from senders that are
	// neither a device nor a package instance; empty = such lines carry no tenant. Site collectors need
	// none: the gateway sets the tenant of their token on everything they send.
	SyslogDefaultTenant string

	// Tenant of the agent (empty for the central collector, whose lines carry a tenant label).
	Tenant string
	// LogRules: all enabled log processing rules; Generate picks those that apply to this agent.
	LogRules []logproc.Rule
	// LogSalt makes pseudonyms of masked values unguessable (same for all agents of the installation).
	LogSalt string
}

// Result is a generated configuration.
type Result struct {
	Content string
	Hash    string
}

// Generate builds the Alloy configuration for one agent.
func Generate(t Target) Result {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	w("// Generated by Ironwatch for %s (%s) – changes are overwritten.\n\n", t.AgentID, t.Kind)

	writeSinks(&b, t)

	switch t.Kind {
	case KindServer:
		writeServer(&b, t)
	case KindCollector, KindCentral:
		writeCollector(&b, t)
	}

	content := b.String()
	if block := logRulesBlock(t); block != "" {
		// every log pipeline ends in the rules, which forward to the sink
		content = strings.ReplaceAll(content, "[loki.write.ironwatch.receiver]", "[loki.process.ironwatch_rules.receiver]") + block
	}
	sum := sha256.Sum256([]byte(content))
	return Result{Content: content, Hash: hex.EncodeToString(sum[:])}
}

// q quotes a string for Alloy (Go string literal syntax).
func q(s string) string { return strconv.Quote(s) }

func writeSinks(b *strings.Builder, t Target) {
	auth := ""
	if t.Token != "" {
		auth = "\n    bearer_token = " + q(t.Token)
	}
	metricsAuth, logsAuth := auth, auth
	basic := func(file string) string {
		if t.BasicAuthUser == "" || file == "" {
			return ""
		}
		return fmt.Sprintf("\n    basic_auth {\n      username      = %s\n      password_file = %s\n    }", q(t.BasicAuthUser), q(file))
	}
	if t.Token == "" {
		metricsAuth, logsAuth = basic(t.MetricsPasswordFile), basic(t.LogsPasswordFile)
	}
	// Central: tenant/host labels come from each target; agents: labels identify the sender.
	labels := ""
	if t.Kind != KindCentral {
		os := t.OS
		if t.Kind == KindCollector {
			os = "collector"
		}
		labels = fmt.Sprintf(`
  external_labels = {
    site = %s,
    host = %s,
    os   = %s,
  }`, q(t.Site), q(t.AgentID), q(os))
	}
	fmt.Fprintf(b, `prometheus.remote_write "ironwatch" {
  endpoint {
    url = %s%s
  }%s
  // metrics are kept on disk (write-ahead log) while Ironwatch is unreachable and sent later
  wal {
    max_keepalive_time = "8h"
  }
}

loki.write "ironwatch" {
  endpoint {
    url = %s%s
    // while Ironwatch is unreachable: keep retrying for up to 3 days; the log sources wait meanwhile and
    // read on afterwards (journal, files and event logs from their saved positions)
    max_backoff_period  = "1m"
    max_backoff_retries = 4320
  }%s
}

`, q(t.MetricsURL), metricsAuth, labels, q(t.LogsURL), logsAuth, labels)
}

func scrape(b *strings.Builder, name, targets, interval string) {
	fmt.Fprintf(b, `prometheus.scrape %s {
  targets         = %s
  scrape_interval = %s
  forward_to      = [prometheus.remote_write.ironwatch.receiver]
}

`, q(name), targets, q(interval))
}

func writeServer(b *strings.Builder, t Target) {
	var logPaths []string
	webPaths := map[string]string{} // path → web server (its lines carry the webserver label)
	hasIIS, hasDocker, hasDisks := false, false, false
	scanHours := 0     // image scan module: rescan interval (0 = not assigned)
	var roles []string // Windows server roles, in the order of ModuleTypes
	for _, typ := range ModuleTypes {
		if IsServerRole(typ) && slices.ContainsFunc(t.Modules, func(m Module) bool { return m.Type == typ }) {
			roles = append(roles, typ)
		}
	}
	for _, m := range t.Modules {
		switch m.Type {
		case ModLogFiles:
			logPaths = append(logPaths, m.Paths...)
		case ModIIS:
			hasIIS = true
		case ModDocker:
			hasDocker = true
		case ModDiskHealth:
			hasDisks = true
		case ModImageScan:
			scanHours = m.ScanHoursOrDefault()
		case ModApache, ModNginx:
			for _, p := range m.Paths {
				if _, dup := webPaths[p]; !dup {
					webPaths[p] = m.Type
				}
			}
		}
	}

	if t.OS == "windows" {
		collectors := []string{"cpu", "logical_disk", "memory", "net", "os", "service", "system"}
		if hasIIS {
			collectors = append(collectors, "iis")
			logPaths = append(logPaths, `C:/inetpub/logs/LogFiles/W3SVC*/*.log`)
		}
		// the DNS and DHCP servers' own performance counters (queries, errors, leases)
		if slices.Contains(roles, ModWinDNS) {
			collectors = append(collectors, "dns")
		}
		if slices.Contains(roles, ModWinDHCP) {
			collectors = append(collectors, "dhcp")
		}
		var dirs []string
		if hasDisks {
			// disk and Storage Spaces health, written by the scheduled task "Ironwatch disk health"
			dirs = append(dirs, q(DiskHealthDir["windows"]))
		}
		if len(roles) > 0 {
			// server roles, written by the scheduled task "Ironwatch server roles"
			dirs = append(dirs, q(ServerRolesDir))
		}
		textfile := ""
		if len(dirs) > 0 {
			collectors = append(collectors, "textfile")
			marker := ""
			if len(roles) > 0 {
				marker = "    " + ServerRolesMarker + " " + strings.Join(roles, " ") + "\n"
			}
			textfile = fmt.Sprintf("\n  textfile {\n%s    directories = [%s]\n  }\n", marker, strings.Join(dirs, ", "))
		}
		quoted := make([]string, len(collectors))
		for i, c := range collectors {
			quoted[i] = q(c)
		}
		fmt.Fprintf(b, "prometheus.exporter.windows \"host\" {\n  enabled_collectors = [%s]\n%s}\n\n", strings.Join(quoted, ", "), textfile)
		scrape(b, "host", "prometheus.exporter.windows.host.targets", "30s")
		// The numeric event level is language-independent (levelText is localized):
		// 1 critical, 2 error, 3 warning, 4/0 information, 5 verbose.
		b.WriteString(`loki.process "eventlog" {
  forward_to = [loki.write.ironwatch.receiver]

  stage.regex {
    expression = "\"level\":(?P<level_num>\\d)"
  }
  stage.template {
    source   = "level"
    template = "{{ if eq .level_num \"1\" }}critical{{ else if eq .level_num \"2\" }}error{{ else if eq .level_num \"3\" }}warning{{ else if eq .level_num \"5\" }}debug{{ else }}info{{ end }}"
  }
  stage.labels {
    values = {level = ""}
  }
}

`)
		for _, log := range []string{"System", "Application", "Security"} {
			fmt.Fprintf(b, `loki.source.windowsevent %s {
  eventlog_name          = %s
  use_incoming_timestamp = true
  labels                 = {source = "eventlog", eventlog = %s}
  forward_to             = [loki.process.eventlog.receiver]
}

`, q(strings.ToLower(log)), q(log), q(log))
		}
	} else {
		// systemd: failed units are shown on the host page
		b.WriteString(`prometheus.exporter.unix "host" {
  enable_collectors = ["systemd"]

  systemd {
    unit_include = ".+\\.service"
  }
`)
		if hasDisks {
			// SMART, software RAID and ZFS, written as root by ironwatch-disk-health.timer
			fmt.Fprintf(b, "\n  textfile {\n    directory = %s\n  }\n", q(DiskHealthDir["linux"]))
		}
		b.WriteString("}\n\n")
		scrape(b, "host", "prometheus.exporter.unix.host.targets", "30s")
		b.WriteString(`loki.relabel "journal" {
  forward_to = []

  rule {
    source_labels = ["__journal__systemd_unit"]
    target_label  = "unit"
  }
  rule {
    source_labels = ["__journal_priority_keyword"]
    target_label  = "level"
  }
}

loki.source.journal "journal" {
  max_age       = "12h"
  relabel_rules = loki.relabel.journal.rules
  labels        = {source = "journal"}
  forward_to    = [loki.write.ironwatch.receiver]
}

`)
		logPaths = append([]string{"/var/log/*.log"}, logPaths...)
		if hasDocker {
			b.WriteString(dockerConfig)
		}
		if scanHours > 0 {
			// read by the root helper ironwatch-image-scan.timer (Trivy), which reports to Ironwatch directly
			fmt.Fprintf(b, "%s %dh\n\n", ImageScanMarker, scanHours)
		}
		if t.Container {
			b.WriteString(containerCPUConfig)
		}
	}

	// a path of a web server module is read once, as that web server's log (e.g. after a log files profile
	// for the same directory was turned into a web server module)
	logPaths = slices.DeleteFunc(logPaths, func(p string) bool { _, web := webPaths[p]; return web })
	if len(logPaths) > 0 || len(webPaths) > 0 {
		var targets []string
		for _, p := range dedupe(logPaths) {
			targets = append(targets, fmt.Sprintf("    {\"__path__\" = %s, \"source\" = \"file\"},", q(p)))
		}
		web := make([]string, 0, len(webPaths))
		for p := range webPaths {
			web = append(web, p)
		}
		for _, p := range dedupe(web) {
			targets = append(targets, fmt.Sprintf("    {\"__path__\" = %s, \"source\" = \"file\", %s = %s},", q(p), q(WebServerLabel), q(webPaths[p])))
		}
		fmt.Fprintf(b, `local.file_match "files" {
  path_targets = [
%s
  ]
}

loki.source.file "files" {
  targets       = local.file_match.files.targets
  // a file seen for the first time is read from its end: no import of old lines with today's date
  tail_from_end = true
  forward_to    = [loki.process.files.receiver]
}

%s`, strings.Join(targets, "\n"), levelFromLine("files"))
	}

	for i, m := range t.Modules {
		name := fmt.Sprintf("%s_%d", m.Type, i)
		instance := m.Label
		if instance == "" {
			instance = m.Type
		}
		switch m.Type {
		case ModMSSQL:
			fmt.Fprintf(b, "prometheus.exporter.mssql %s {\n  connection_string = %s\n}\n\n", q(name), q(m.Secret["dsn"]))
		case ModMySQL:
			fmt.Fprintf(b, "prometheus.exporter.mysql %s {\n  data_source_name = %s\n}\n\n", q(name), q(m.Secret["dsn"]))
		case ModPostgres:
			fmt.Fprintf(b, "prometheus.exporter.postgres %s {\n  data_source_names = [%s]\n}\n\n", q(name), q(m.Secret["dsn"]))
		case ModPrometheus:
			// the endpoint labels its series with the module instance itself
			if block, err := PrometheusTarget(name, instance, m.Secret["dsn"]); err == nil {
				b.WriteString(block)
			}
			continue
		case ModNginx:
			// optional: the metrics of a local nginx-prometheus-exporter (nginx_up, nginx_http_requests_total, …)
			if m.Secret["dsn"] != "" {
				if block, err := PrometheusTarget(name, instance, m.Secret["dsn"]); err == nil {
					b.WriteString(block)
				}
			}
			continue
		case ModHAProxy, ModTraefik, ModCaddy:
			// the proxy's own metrics endpoint; the webserver label tells the products apart (state, alerts)
			if block, err := prometheusTarget(name, instance, ProxyMetricsURL(m.Type, m.Secret["dsn"]),
				map[string]string{WebServerLabel: m.Type}); err == nil {
				b.WriteString(block)
			}
			continue
		case ModApache:
			fmt.Fprintf(b, "prometheus.exporter.apache %s {\n  scrape_uri = %s\n}\n\n", q(name), q(ApacheStatusURL(m.Secret["dsn"])))
		case ModRedis:
			addr, user, pw, err := RedisConnection(m.Secret["dsn"])
			if err != nil {
				continue
			}
			fmt.Fprintf(b, "prometheus.exporter.redis %s {\n  redis_addr         = %s\n", q(name), q(addr))
			if user != "" {
				fmt.Fprintf(b, "  redis_user         = %s\n", q(user))
			}
			if pw != "" {
				fmt.Fprintf(b, "  redis_password     = %s\n", q(pw))
			}
			// no CONFIG GET, which needs a privileged user: memory limit, keys and persistence come from INFO
			b.WriteString("  config_command     = \"-\"\n  redis_metrics_only = true\n}\n\n")
		case ModMongoDB:
			// server status and replica set state only: a user with the role clusterMonitor suffices
			fmt.Fprintf(b, `prometheus.exporter.mongodb %s {
  mongodb_uri              = %s
  direct_connect           = true
  collect_all              = false
  enable_diagnostic_data   = true
  enable_replicaset_status = true
}

`, q(name), q(strings.TrimSpace(m.Secret["dsn"])))
		default:
			continue
		}
		// label every series of this exporter with the module instance (shown in alerts)
		fmt.Fprintf(b, `discovery.relabel %s {
  targets = prometheus.exporter.%s.%s.targets
  rule {
    target_label = "instance"
    replacement  = %s
  }
}

`, q(name), m.Type, name, q(instance))
		scrape(b, name, fmt.Sprintf("discovery.relabel.%s.output", name), "60s")
	}
}

const blackboxModules = `modules:
  http_2xx:
    prober: http
    timeout: 10s
    http:
      preferred_ip_protocol: ip4
      follow_redirects: true
  tcp_connect:
    prober: tcp
    timeout: 10s
    tcp:
      preferred_ip_protocol: ip4
  icmp:
    prober: icmp
    timeout: 5s
    icmp:
      preferred_ip_protocol: ip4
`

var checkModule = map[string]string{"http": "http_2xx", "tcp": "tcp_connect", "icmp": "icmp"}

func writeCollector(b *strings.Builder, t Target) {
	central := t.Kind == KindCentral

	if !central {
		// the collector reports itself so "system unreachable" also covers the collector
		b.WriteString("prometheus.exporter.self \"self\" { }\n\n")
		scrape(b, "self", "prometheus.exporter.self.self.targets", "30s")
	}

	// syslog from network devices; the sender's address is mapped to the device name
	var rules []string
	if central && t.SyslogDefaultTenant != "" {
		// unknown senders: the default tenant; the rules of known senders below overwrite it
		rules = append(rules, fmt.Sprintf(`  rule {
    target_label  = "tenant"
    replacement   = %s
  }`, q(t.SyslogDefaultTenant)))
	}
	senders := make([]SyslogHost, 0, len(t.Devices)+len(t.SyslogHosts))
	for _, d := range t.Devices {
		senders = append(senders, SyslogHost{Name: d.Name, Address: d.Address, Tenant: d.Tenant})
	}
	senders = append(senders, t.SyslogHosts...)
	seen := map[string]bool{}
	for _, d := range senders {
		// one name per address (relabel rules would let the last one win): devices first
		if seen[d.Address] {
			continue
		}
		seen[d.Address] = true
		rules = append(rules, fmt.Sprintf(`  rule {
    source_labels = ["__syslog_connection_ip_address"]
    regex         = %s
    target_label  = "host"
    replacement   = %s
  }`, q(regexp.QuoteMeta(d.Address)), q(d.Name)))
		if central {
			rules = append(rules, fmt.Sprintf(`  rule {
    source_labels = ["__syslog_connection_ip_address"]
    regex         = %s
    target_label  = "tenant"
    replacement   = %s
  }`, q(regexp.QuoteMeta(d.Address)), q(d.Tenant)))
		}
	}
	// site collectors name themselves, so the list of unknown senders can tell the collectors apart
	// (display only: the tenant of their lines is set by the gateway, whatever labels they send)
	listenerLabels := `{source = "syslog"}`
	if !central {
		listenerLabels = fmt.Sprintf(`{source = "syslog", %s = %s}`, SyslogCollectorLabel, q(t.AgentID))
	}
	fmt.Fprintf(b, `loki.relabel "syslog" {
  forward_to = []

  rule {
    source_labels = ["__syslog_message_hostname"]
    target_label  = "host"
  }
  rule {
    source_labels = ["__syslog_connection_ip_address"]
    target_label  = "source_ip"
  }
  rule {
    source_labels = ["__syslog_message_severity"]
    target_label  = "level"
  }
%s
}

loki.source.syslog "syslog" {
  listener {
    address       = "0.0.0.0:1514"
    protocol      = "udp"
    syslog_format = "rfc3164"
    labels        = %[2]s
  }
  listener {
    address       = "0.0.0.0:1514"
    protocol      = "tcp"
    syslog_format = "rfc5424"
    labels        = %[2]s
  }
  relabel_rules = loki.relabel.syslog.rules
  forward_to    = [loki.write.ironwatch.receiver]
}

`, strings.Join(rules, "\n"), listenerLabels)

	if len(t.Devices) > 0 {
		writeSNMP(b, t)
	}
	if len(t.Checks) > 0 {
		var targets []string
		for _, c := range t.Checks {
			targets = append(targets, fmt.Sprintf(`  target {
    name    = %s
    address = %s
    module  = %s
    labels  = {check = %s, tenant = %s, target = %s, check_type = %s}
  }`, q(c.Name), q(c.Target), q(checkModule[c.Type]), q(c.Name), q(c.Tenant), q(c.Target), q(c.Type)))
		}
		fmt.Fprintf(b, `prometheus.exporter.blackbox "checks" {
  config = %s
%s
}

`, q(blackboxModules), strings.Join(targets, "\n"))
		scrape(b, "checks", "prometheus.exporter.blackbox.checks.targets", "60s")
	}
}

func writeSNMP(b *strings.Builder, t Target) {
	var auths strings.Builder
	auths.WriteString("auths:\n")
	var targets []string
	for i, d := range t.Devices {
		authName := fmt.Sprintf("dev_%d", i)
		a := d.SNMP
		if a.Version == "3" {
			level := "noAuthNoPriv"
			if a.AuthPassword != "" {
				level = "authNoPriv"
			}
			if a.PrivPassword != "" {
				level = "authPriv"
			}
			fmt.Fprintf(&auths, "  %s:\n    version: 3\n    username: %s\n    security_level: %s\n", authName, yamlQ(a.Username), level)
			if a.AuthPassword != "" {
				fmt.Fprintf(&auths, "    auth_protocol: %s\n    password: %s\n", yamlQ(orDefault(a.AuthProtocol, "SHA")), yamlQ(a.AuthPassword))
			}
			if a.PrivPassword != "" {
				fmt.Fprintf(&auths, "    priv_protocol: %s\n    priv_password: %s\n", yamlQ(orDefault(a.PrivProtocol, "AES")), yamlQ(a.PrivPassword))
			}
		} else {
			fmt.Fprintf(&auths, "  %s:\n    version: 2\n    community: %s\n", authName, yamlQ(orDefault(a.Community, "public")))
		}
		// block labels must be identifiers; the device name is kept in the "host" label
		targets = append(targets, fmt.Sprintf(`  target %s {
    address = %s
    module  = %s
    auth    = %s
    labels  = {host = %s, site = %s, tenant = %s, os = "network"}
  }`, q(identifier("dev", i, d.Name)), q(d.Address), q(d.Modules), q(authName), q(d.Name), q(d.Site), q(d.Tenant)))
	}
	fmt.Fprintf(b, `prometheus.exporter.snmp "devices" {
  config_merge_strategy = "merge"
  config                = %s
%s
}

`, q(auths.String()), strings.Join(targets, "\n"))
	scrape(b, "snmp", "prometheus.exporter.snmp.devices.targets", "60s")
}

var nonIdent = regexp.MustCompile(`[^A-Za-z0-9_]`)

// identifier turns a name into a unique Alloy identifier, e.g. "fw-01" → "dev_1_fw_01".
func identifier(prefix string, i int, name string) string {
	return fmt.Sprintf("%s_%d_%s", prefix, i, nonIdent.ReplaceAllString(name, "_"))
}

// GenerateModule wraps the configuration into an Alloy module with the custom
// component "agent", which the local agent config instantiates after importing it (import.file).
func GenerateModule(t Target) Result {
	inner := Generate(t).Content
	var b strings.Builder
	b.WriteString("declare \"agent\" {\n")
	for _, line := range strings.Split(strings.TrimRight(inner, "\n"), "\n") {
		if line != "" {
			b.WriteString("  ")
		}
		b.WriteString(line)
		b.WriteString("\n")
	}
	b.WriteString("}\n")
	content := b.String()
	sum := sha256.Sum256([]byte(content))
	return Result{Content: content, Hash: hex.EncodeToString(sum[:])}
}

// yamlQ quotes a value for YAML (double-quoted scalar, JSON-compatible escaping).
func yamlQ(s string) string { return strconv.Quote(s) }

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// levelFromLine detects the severity of plain-text log lines: the first level word
// near the start of the line (where log formats put it), lower-cased.
func levelFromLine(name string) string {
	return fmt.Sprintf(`loki.process %s {
  forward_to = [loki.write.ironwatch.receiver]

  stage.regex {
    expression = %s
  }
  stage.template {
    source   = "level"
    template = "{{ ToLower .Value }}"
  }
  stage.labels {
    values = {level = ""}
  }
}

`, q(name), q(LevelPattern))
}

// dockerConfig: per-container metrics (cAdvisor) and logs of all containers on a Linux host.
// Only the series Ironwatch shows are kept, with the container name and Compose project/service.
// With the containerd image store (default for new Docker installations since 29) cAdvisor's Docker
// handler also needs the containerd socket. Its containerd handler would then claim Docker's containers
// too and report IDs instead of names, so it gets a namespace that Docker does not use ("moby").
var dockerConfig = `prometheus.exporter.cadvisor "docker" {
  docker_host                  = "unix:///var/run/docker.sock"
  containerd_host              = "/run/containerd/containerd.sock"
  containerd_namespace         = "ironwatch-unused"
  docker_only                  = true
  enabled_metrics              = ["cpu", "memory", "network"]
  store_container_labels       = false
  allowlisted_container_labels = ["com.docker.compose.project", "com.docker.compose.service"]
}

prometheus.scrape "docker" {
  targets         = prometheus.exporter.cadvisor.docker.targets
  scrape_interval = "30s"
  forward_to      = [prometheus.relabel.docker.receiver]
}

prometheus.relabel "docker" {
  forward_to = [prometheus.remote_write.ironwatch.receiver]

  rule {
    source_labels = ["__name__"]
    regex         = "` + DockerMetrics + `"
    action        = "keep"
  }
  rule {
    source_labels = ["name"]
    regex         = ""
    action        = "drop"
  }
  rule {
    regex       = "container_label_com_docker_compose_(project|service)"
    replacement = "compose_$1"
    action      = "labelmap"
  }
  rule {
    regex  = "id|container_label_.+"
    action = "labeldrop"
  }
}

// running containers only: stopped ones have no new log lines (and would be polled again and again)
discovery.docker "containers" {
  host = "unix:///var/run/docker.sock"

  filter {
    name   = "status"
    values = ["running"]
  }
}

// one target per container (discovery.docker returns one per published port)
discovery.relabel "containers" {
  targets = discovery.docker.containers.targets

  rule {
    action = "labeldrop"
    regex  = "__meta_docker_port_.+"
  }
  rule {
    source_labels = ["__meta_docker_container_id"]
    target_label  = "__address__"
  }
  rule {
    source_labels = ["__meta_docker_container_name"]
    regex         = "/?(.*)"
    target_label  = "container"
  }
  // on the Ironwatch host itself: the stack already collects the logs of its own containers
  rule {
    source_labels = ["__meta_docker_container_label_com_docker_compose_project"]
    regex         = "ironwatch"
    action        = "drop"
  }
}

loki.source.docker "containers" {
  host       = "unix:///var/run/docker.sock"
  targets    = discovery.relabel.containers.output
  labels     = {source = "container"}
  forward_to = [loki.process.containers.receiver]
}

` + levelFromLine("containers")

// containerCPUConfig: in a container (e.g. LXC on Proxmox) /proc/stat shows the CPU times of the whole host,
// so node_cpu_seconds_total reports the host's usage. The container's own CPU time comes from its root
// cgroup; it is sent as ironwatch_container_cpu_seconds_total and preferred by alerting.CPUQuery.
const containerCPUConfig = `prometheus.exporter.cadvisor "cgroup" {
  docker_only     = true
  enabled_metrics = ["cpu"]
}

prometheus.scrape "cgroup" {
  targets         = prometheus.exporter.cadvisor.cgroup.targets
  scrape_interval = "30s"
  forward_to      = [prometheus.relabel.cgroup.receiver]
}

prometheus.relabel "cgroup" {
  forward_to = [prometheus.remote_write.ironwatch.receiver]

  rule {
    source_labels = ["__name__", "id"]
    separator     = "@"
    regex         = "container_cpu_usage_seconds_total@/"
    action        = "keep"
  }
  rule {
    target_label = "__name__"
    replacement  = "ironwatch_container_cpu_seconds_total"
  }
  rule {
    regex  = "id|cpu"
    action = "labeldrop"
  }
}

`

// DockerMetrics are the cAdvisor series the Docker module keeps.
const DockerMetrics = `container_(cpu_usage_seconds_total|memory_working_set_bytes|spec_memory_limit_bytes|network_(receive|transmit)_bytes_total|last_seen|start_time_seconds)`

// LevelPattern finds a severity word within the first 80 characters of a log line. The word must stand
// on its own: not part of a name such as "libgpg-error-l10n", "error_log" or a path like "/error-page".
const LevelPattern = `^.{0,80}?(?:^|[^\w./-])(?i:(?P<level>emerg|emergency|alert|crit|critical|err|error|warn|warning|fatal|panic|notice|info|debug))(?:[^\w./-]|$)`

// logRulesBlock turns the log processing rules that apply to this agent into one loki.process component
// ("" = none). Tenant and host of servers and site collectors are fixed, so those scopes are resolved here;
// the central collector's lines carry tenant and host labels and are matched per line.
func logRulesBlock(t Target) string {
	central := t.Kind == KindCentral
	var stages strings.Builder
	for _, r := range logproc.Order(t.LogRules) {
		sc := r.Spec.Scope
		if !central && len(sc.Tenants) > 0 && !slices.Contains(sc.Tenants, t.Tenant) {
			continue
		}
		if t.Kind == KindServer && len(sc.Hosts) > 0 && !slices.Contains(sc.Hosts, t.AgentID) {
			continue
		}
		body := logproc.Stages(r, t.LogSalt)
		if body == "" {
			continue
		}
		fmt.Fprintf(&stages, "\n  // %s\n", strings.Join(strings.Fields(r.Name), " "))
		sel := logproc.Selector(sc, central, t.Kind != KindServer)
		if f := logproc.LineFilter(r); f != "" {
			if sel == "" {
				sel = `{source=~".+"}`
			}
			sel += f
		}
		if sel != "" {
			fmt.Fprintf(&stages, "  stage.match {\n    selector = %s\n%s  }\n", q(sel), indent(body))
		} else {
			stages.WriteString(body)
		}
		if bySource := logproc.SourceSelector(r, central); bySource != "" && t.Kind != KindServer {
			fmt.Fprintf(&stages, "  stage.match {\n    selector = %s\n%s  }\n", q(bySource), indent(body))
		}
	}
	if hasWebServerLogs(t) {
		// after the rules: a masked client address becomes a pseudonymous client_ip field
		stages.WriteString(accessLogStages)
	}
	if stages.Len() == 0 {
		return ""
	}
	return "// log processing rules (Settings → Log processing): masking first, then field extraction\n" +
		"loki.process \"ironwatch_rules\" {\n  forward_to = [loki.write.ironwatch.receiver]\n" + stages.String() + "}\n\n"
}

func hasWebServerLogs(t Target) bool {
	return t.Kind == KindServer && slices.ContainsFunc(t.Modules, func(m Module) bool { return IsWebServer(m.Type) && len(m.Paths) > 0 })
}

// ApacheStatusURL returns the status page to read: raw, or DefaultApacheStatusURL if raw is empty or no http(s)
// URL. Without a query the machine-readable variant ("?auto") is used.
func ApacheStatusURL(raw string) string {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if raw == "" || err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return DefaultApacheStatusURL
	}
	if u.RawQuery == "" {
		u.RawQuery = "auto"
	}
	return u.String()
}

// AccessLogPattern reads a line of the Common or Combined Log Format, as Apache and nginx write it by default,
// optionally prefixed with "vhost:port " (Apache's vhost_combined). Path and referer are kept without the query
// string: it is not needed for the statistics and often carries personal data.
const AccessLogPattern = `^(?:(?P<vhost>[^\s:"]+):\d+ )?(?P<client_ip>\S+) \S+ \S+ \[[^\]]+\] "(?:(?P<method>[A-Z]+) (?P<path>[^\s?"]*)[^\s"]* [^"]*|[^"]*)" (?P<status>\d{3}) (?P<bytes>\d+|-)(?: "(?P<referer>[^"?]*)[^"]*" "(?P<user_agent>[^"]*)")?`

// AccessLogFields are the fields an access log line is split into (the named groups of AccessLogPattern).
var AccessLogFields = []string{"vhost", "client_ip", "method", "path", "status", "bytes", "referer", "user_agent"}

var groupName = regexp.MustCompile(`\(\?P<([A-Za-z_][A-Za-z0-9_]*)>`)

// accessLogStages split the access log lines of web server modules into fields and set their level from the
// status (5xx error, 4xx warning, else info). Error log lines of the same files do not match and keep their level.
var accessLogStages = func() string {
	expr := groupName.ReplaceAllString(AccessLogPattern, "(?P<iwa_$1>")
	meta := make([]string, len(AccessLogFields))
	for i, f := range AccessLogFields {
		meta[i] = fmt.Sprintf("%s = %s", f, q("iwa_"+f))
	}
	// LogQL strings in Alloy's match selector must be double-quoted (no backticks)
	selector := fmt.Sprintf("{%s=~\".+\"} |~ %s", WebServerLabel, q(AccessLogPattern))
	return fmt.Sprintf(`
  // web server access logs (Common/Combined Log Format): fields for the access statistics
  stage.match {
    selector = %s

    stage.regex {
      expression = %s
    }
    stage.structured_metadata {
      values = {%s}
    }
    stage.template {
      source   = "iwa_level"
      template = %s
    }
    stage.labels {
      values = {level = "iwa_level"}
    }
  }
`, q(selector), q(expr), strings.Join(meta, ", "),
		q(`{{ if hasPrefix "5" .iwa_status }}error{{ else if hasPrefix "4" .iwa_status }}warning{{ else }}info{{ end }}`))
}()

func indent(s string) string {
	lines := strings.Split(strings.TrimSuffix(s, "\n"), "\n")
	for i, l := range lines {
		lines[i] = "  " + l
	}
	return strings.Join(lines, "\n") + "\n"
}
