// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package agentcfg

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"ironwatch/internal/auth"
	"ironwatch/internal/logproc"
	"ironwatch/internal/publicurl"
	"ironwatch/internal/store"
	"ironwatch/internal/vault"
)

// ModulePath serves each agent its configuration as an Alloy module. A small updater on the agent
// (systemd timer, scheduled task, collector side container) fetches it every minute into a file that Alloy
// imports, so agents start and keep running with the last module while Ironwatch is unreachable:
//
//	import.file "ironwatch" { filename = "/etc/alloy/ironwatch-module.alloy" … }
//	ironwatch.agent "main" { }
//
// Agents installed before 0.1.14 fetch it directly with import.http, which needs Ironwatch at start.
// (Alloy's remotecfg cannot be used: in 1.20 exporters inside remotecfg are not
// reachable by their own scrapes – "failed to parse URL path … invalid path".)
const ModulePath = "/agent/module"

// CentralTenant marks the collector running inside the stack.
const CentralTenant = "platform"

// ConfigDelivered is stored as config status after an agent fetched its module.
const ConfigDelivered = "delivered"

// Service generates and serves agent modules.
type Service struct {
	st    *store.Store
	vault *vault.Vault
	log   *slog.Logger
	// centralToken authenticates the collector inside the stack (from the secrets volume).
	centralToken string
	// Internal ingest endpoints used by the central collector.
	internalMetrics, internalLogs string
	// basic auth of the central collector towards VictoriaMetrics/VictoriaLogs (password files)
	centralUser, centralMetricsPW, centralLogsPW string
	// syslog rules and sender addresses of extension packages (nil = none)
	packageSyslog PackageSyslog

	// refusals already written to the audit log (tenant|id|code → when), see auditRefusal
	refusedMu sync.Mutex
	refusedAt map[string]time.Time
}

// PackageSender is an instance of an extension package that sends syslog from a known address.
type PackageSender struct {
	SyslogHost
	Collector string // '' = central collector
}

// PackageSyslog returns the syslog rules of extension packages (already scoped) and their senders.
type PackageSyslog func(ctx context.Context) ([]logproc.Rule, []PackageSender, error)

// SetPackageSyslog lets collectors apply the syslog rules of extension packages.
func (s *Service) SetPackageSyslog(f PackageSyslog) { s.packageSyslog = f }

// SetCentralAuth makes the central collector authenticate at VictoriaMetrics/VictoriaLogs with
// user and the passwords in the given files (paths inside the collector container).
func (s *Service) SetCentralAuth(user, metricsPasswordFile, logsPasswordFile string) {
	s.centralUser, s.centralMetricsPW, s.centralLogsPW = user, metricsPasswordFile, logsPasswordFile
}

func NewService(st *store.Store, v *vault.Vault, log *slog.Logger, centralToken, internalMetrics, internalLogs string) *Service {
	return &Service{st: st, vault: v, log: log, centralToken: centralToken, internalMetrics: internalMetrics, internalLogs: internalLogs}
}

type caller struct {
	tenant, token string
	tokenID       int64
	tokenKind     string
	central       bool
	baseURL       string
}

var errUnauthorized = errors.New("unauthorized")

func (s *Service) identify(r *http.Request) (caller, error) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || token == "" {
		return caller{}, errUnauthorized
	}
	if s.centralToken != "" && subtle.ConstantTimeCompare([]byte(token), []byte(s.centralToken)) == 1 {
		return caller{tenant: CentralTenant, central: true}, nil
	}
	tok, err := s.st.AgentTokenByHash(r.Context(), auth.HashToken(token))
	if errors.Is(err, store.ErrNotFound) {
		return caller{}, errUnauthorized
	}
	if err != nil {
		return caller{}, err
	}
	// Agents reach the core through the gateway; they push data to the same address.
	return caller{tenant: tok.Tenant, token: token, tokenID: tok.ID, tokenKind: tok.Kind, baseURL: publicurl.Base(r)}, nil
}

// containerVirt matches container types reported by systemd-detect-virt -c ("none" and "" do not).
var containerVirt = regexp.MustCompile(`^(lxc|lxc-libvirt|openvz|systemd-nspawn|docker|podman|rkt|wsl|proot|pouch)$`)

// Identify authenticates an agent request by its token alone: the tenant of the token, or central=true for
// the collector inside the stack. It returns ErrUnauthorized for bad tokens. It does not check the agent key –
// use it only where no agent-specific data is returned (e.g. the tenant's Wazuh group for the installers).
func (s *Service) Identify(r *http.Request) (tenant string, central bool, err error) {
	c, err := s.identify(r)
	if errors.Is(err, errUnauthorized) {
		return "", false, ErrUnauthorized
	}
	return c.tenant, c.central, err
}

// ErrUnauthorized is returned for missing, invalid or revoked agent tokens.
var ErrUnauthorized = errUnauthorized

var agentID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

// ServeHTTP answers GET /agent/module with the agent's Alloy module.
func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c, err := s.identify(r)
	if errors.Is(err, errUnauthorized) {
		http.Error(w, "invalid or revoked token", http.StatusUnauthorized)
		return
	}
	if err != nil {
		s.log.Error("agent auth failed", "err", err)
		http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
		return
	}
	q := r.URL.Query()
	id := q.Get("id")
	site := q.Get("site")
	if !agentID.MatchString(id) || (site != "" && !agentID.MatchString(site)) {
		http.Error(w, "id must be a host name; site may contain A-Z a-z 0-9 . _ -", http.StatusBadRequest)
		return
	}
	kind := KindServer
	if c.central || q.Get("role") == KindCollector {
		kind = KindCollector
	}
	osName := "linux"
	if strings.EqualFold(q.Get("os"), "windows") {
		osName = "windows"
	}
	// may this token act as this agent? (binding: see binding.go)
	cl, err := s.authorize(r.Context(), r, c, id, kind, true)
	if s.refuse(w, r, c, id, err) {
		return
	}
	agent := store.Agent{Tenant: c.tenant, AgentID: id, Name: id, Kind: kind, OS: osName, Site: site, Version: q.Get("version")}
	if !c.central {
		agent.TokenID = &c.tokenID
	}

	// The configuration is built before a new binding is stored, so that a key is issued only together
	// with a module (the updater may lose a key from a failed response).
	target, err := s.target(r.Context(), c, agent)
	if err == nil && target.Kind == KindServer && target.OS == "linux" {
		// set by the installer from `systemd-detect-virt -c` (lxc, systemd-nspawn, …; empty on VMs/hardware)
		target.Container = containerVirt.MatchString(q.Get("virt"))
	}
	if err != nil {
		s.log.Error("agent config build failed", "agent", id, "err", err)
		http.Error(w, "config build failed", http.StatusInternalServerError)
		return
	}
	res := GenerateModule(target)
	if cl != nil {
		if s.refuse(w, r, c, id, s.commit(r.Context(), c, id, cl, requestIP(r))) {
			return
		}
		if cl.key != "" {
			s.log.Info("agent key issued", "tenant", c.tenant, "agent", id, "kind", kind)
		}
	}

	agent, err = s.st.UpsertAgent(r.Context(), agent)
	if err != nil {
		s.log.Error("agent registration failed", "err", err)
		http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
		return
	}
	// services found by the agent's updater (agents since 0.1.14), offered for one-click monitoring
	if q.Has("found") {
		if err := s.st.SetAgentDiscovered(r.Context(), agent.ID, ParseFound(q.Get("found"))); err != nil {
			s.log.Warn("record discovered services failed", "err", err)
		}
	}
	if err := s.st.AgentConfigServed(r.Context(), agent.ID, res.Hash, ConfigDelivered, nil); err != nil {
		s.log.Warn("record agent config failed", "err", err)
	}
	if cl != nil && cl.key != "" {
		w.Header().Set(KeyHeader, cl.key)
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("ETag", `"`+res.Hash+`"`)
	_, _ = w.Write([]byte(res.Content))
}

// target collects everything that belongs into an agent's configuration.
func (s *Service) target(ctx context.Context, c caller, a store.Agent) (Target, error) {
	t := Target{Kind: a.Kind, AgentID: a.AgentID, OS: a.OS, Site: a.Site}
	if c.central {
		t.Kind = KindCentral
		t.MetricsURL, t.LogsURL = s.internalMetrics, s.internalLogs
		t.BasicAuthUser, t.MetricsPasswordFile, t.LogsPasswordFile = s.centralUser, s.centralMetricsPW, s.centralLogsPW
	} else {
		t.MetricsURL, t.LogsURL, t.Token = c.baseURL+"/ingest/metrics", c.baseURL+"/ingest/logs", c.token
		t.Tenant = c.tenant
	}
	if err := s.logRules(ctx, &t); err != nil {
		return t, err
	}

	if t.Kind == KindServer {
		mods, err := s.modulesFor(ctx, a)
		if err != nil {
			return t, err
		}
		t.Modules = mods
		return t, nil
	}

	// collectors: devices and checks assigned to them ('' = central collector)
	assigned := a.AgentID
	if c.central {
		assigned = ""
	}
	devices, err := s.st.ListDevices(ctx)
	if err != nil {
		return t, err
	}
	for _, d := range devices {
		if !d.Enabled || d.Collector != assigned || (!c.central && d.TenantSlug != c.tenant) {
			continue
		}
		snmp := SNMPAuth{}
		if len(d.Secret) > 0 {
			if err := s.vault.OpenRow(store.TableDevices, d.ID, d.Secret, &snmp); err != nil {
				return t, err
			}
		}
		snmp.Version = d.SNMPVersion
		t.Devices = append(t.Devices, Device{Name: d.Name, Address: d.Address, Tenant: d.TenantSlug, Site: d.Site, Modules: d.Modules, SNMP: snmp})
	}
	if s.packageSyslog != nil {
		rules, senders, err := s.packageSyslog(ctx)
		if err != nil {
			return t, err
		}
		t.LogRules = append(t.LogRules, rules...)
		for _, p := range senders {
			if p.Collector == assigned && (c.central || p.Tenant == c.tenant) {
				t.SyslogHosts = append(t.SyslogHosts, p.SyslogHost)
			}
		}
	}
	if c.central {
		// unknown senders of the central collector (site collectors: the gateway enforces their token's tenant)
		defaults, err := s.st.SyslogDefaults(ctx)
		if err != nil {
			return t, err
		}
		t.SyslogDefaultTenant = defaults[""].TenantSlug
	}
	checks, err := s.st.ListChecks(ctx)
	if err != nil {
		return t, err
	}
	for _, ck := range checks {
		if !ck.Enabled || ck.Collector != assigned || (!c.central && ck.TenantSlug != c.tenant) {
			continue
		}
		t.Checks = append(t.Checks, Check{Name: ck.Name, Tenant: ck.TenantSlug, Type: ck.Type, Target: ck.Target})
	}
	return t, nil
}

// ProfileSecrets maps module key → secret fields (stored encrypted per profile).
type ProfileSecrets map[string]map[string]string

// ProfileMatches reports whether a profile applies to an agent.
func ProfileMatches(p store.Profile, tenantSlug *string, a store.Agent) bool {
	if !p.Enabled {
		return false
	}
	if tenantSlug != nil && *tenantSlug != a.Tenant {
		return false
	}
	if p.OS != "" && p.OS != a.OS {
		return false
	}
	if p.Site != "" && p.Site != a.Site {
		return false
	}
	if len(p.Hosts) > 0 {
		for _, h := range p.Hosts {
			if strings.EqualFold(h, a.AgentID) {
				return true
			}
		}
		return false
	}
	return true
}

func (s *Service) modulesFor(ctx context.Context, a store.Agent) ([]Module, error) {
	profiles, err := s.st.ListProfiles(ctx)
	if err != nil {
		return nil, err
	}
	tenants, err := s.st.ListTenants(ctx)
	if err != nil {
		return nil, err
	}
	slugs := map[int64]string{}
	for _, t := range tenants {
		slugs[t.ID] = t.Slug
	}
	var out []Module
	for _, p := range profiles {
		var slug *string
		if p.TenantID != nil {
			sl := slugs[*p.TenantID]
			slug = &sl
		}
		if !ProfileMatches(p, slug, a) {
			continue
		}
		var mods []Module
		if err := json.Unmarshal(p.Modules, &mods); err != nil {
			return nil, err
		}
		secrets := ProfileSecrets{}
		if len(p.Secret) > 0 {
			if err := s.vault.OpenRow(store.TableProfiles, p.ID, p.Secret, &secrets); err != nil {
				return nil, err
			}
		}
		for _, m := range mods {
			if (m.Type == ModIIS || IsServerRole(m.Type)) && a.OS != "windows" {
				continue
			}
			if m.Type == ModImageScan && a.OS == "windows" {
				continue
			}
			m.Secret = secrets[m.Key]
			if NeedsSecret(m.Type) && m.Secret["dsn"] == "" {
				continue
			}
			out = append(out, m)
		}
	}
	return out, nil
}

// logRules adds the enabled log processing rules and the pseudonym salt.
func (s *Service) logRules(ctx context.Context, t *Target) error {
	rules, err := s.st.ListLogProcessingRules(ctx)
	if err != nil {
		return err
	}
	for _, r := range rules {
		if r.Enabled {
			t.LogRules = append(t.LogRules, logproc.Rule{Name: r.Name, Spec: r.Spec})
		}
	}
	if len(t.LogRules) == 0 {
		return nil
	}
	t.LogSalt, err = s.st.LogMaskSalt(ctx)
	return err
}
