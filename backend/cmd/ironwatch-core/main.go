// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

// Command ironwatch-core runs the Ironwatch core API.
//
//	ironwatch-core            start the API server
//	ironwatch-core init DIR   create internal secrets and certificates (run once per start, idempotent)
//	ironwatch-core rotate-settings-key DIR
//	                          re-encrypt all stored credentials with a new settings key (core stopped)
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
	_ "time/tzdata" // time zones for notifications (distroless image has no tzdata)

	"ironwatch/internal/agentcfg"
	"ironwatch/internal/alerting"
	"ironwatch/internal/config"
	"ironwatch/internal/extensions"
	"ironwatch/internal/firmware"
	"ironwatch/internal/lifecycle"
	"ironwatch/internal/logproc"
	"ironwatch/internal/netguard"
	"ironwatch/internal/notify"
	"ironwatch/internal/reports"
	"ironwatch/internal/secrets"
	"ironwatch/internal/security"
	"ironwatch/internal/server"
	"ironwatch/internal/store"
	"ironwatch/internal/threatintel"
	"ironwatch/internal/upstream"
	"ironwatch/internal/vault"
	"ironwatch/internal/version"
)

func main() {
	level := slog.LevelInfo
	if os.Getenv("IRONWATCH_DEBUG") == "true" {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level}))

	var err error
	switch {
	case len(os.Args) > 1 && os.Args[1] == "init":
		err = runInit(log, os.Args[2:])
	case len(os.Args) > 1 && os.Args[1] == "rotate-settings-key":
		err = runRotateKey(log, os.Args[2:])
	default:
		err = run(log)
	}
	if err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func runInit(log *slog.Logger, args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: ironwatch-core init DIR")
	}
	created, err := secrets.Init(args[0], secrets.DefaultOwners)
	if err != nil {
		return err
	}
	if len(created) == 0 {
		log.Info("secrets already initialized")
	} else {
		log.Info("secrets created", "files", len(created))
	}
	return nil
}

func run(log *slog.Logger) error {
	cfg, err := config.FromEnv(os.Getenv)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, err := store.Open(ctx, cfg.DatabaseURL, 60*time.Second)
	if err != nil {
		return err
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		return err
	}
	created, err := server.EnsureAdmin(ctx, st, cfg.AdminUser, cfg.AdminPassword)
	if err != nil {
		return err
	}
	if created {
		log.Info("initial admin account created – password must be changed at first login", "user", cfg.AdminUser)
	}

	if cfg.SettingsKey == "" {
		return fmt.Errorf("settings key missing: run `ironwatch-core init` (the init container does this)")
	}
	v, err := vault.New(cfg.SettingsKey)
	if err != nil {
		return err
	}
	// webhook URLs of older versions: from the plain config into the sealed secret
	if n, err := server.MigrateWebhookURLs(ctx, st, v); err != nil {
		log.Error("webhook URLs not (all) encrypted; affected channels keep working unchanged", "err", err, "migrated", n)
	} else if n > 0 {
		log.Info("webhook URLs encrypted", "channels", n)
	}

	// Requests of extension packages and notification channels must not reach the core itself or
	// the stack's internal services (VictoriaMetrics, PostgreSQL, …); exceptions come from the settings.
	stackNets, err := netguard.ParseSubnets(envOr("IRONWATCH_SUBNET", netguard.DefaultStackSubnet))
	if err != nil {
		return fmt.Errorf("IRONWATCH_SUBNET: %w", err)
	}
	guard := netguard.New(stackNets...)
	guard.WatchStack(ctx, netguard.StackServices, time.Minute)

	extMgr := extensions.NewManager(st, v, log, cfg.VictoriaMetricsURL)
	extMgr.SetDialer(guard.DialContext)
	extMgr.SetImportAuth(config.UpstreamUser, cfg.VictoriaMetricsPassword)
	if err := extMgr.Reload(ctx); err != nil {
		return err
	}
	agentSvc := agentcfg.NewService(st, v, log, cfg.CollectorToken,
		cfg.VictoriaMetricsURL+"/api/v1/write", cfg.VictoriaLogsURL+"/insert/loki/api/v1/push?_msg_field="+upstream.MsgFields)
	if cfg.VictoriaMetricsPassword != "" || cfg.VictoriaLogsPassword != "" {
		// the central collector reads the passwords from its own directory of the secrets volume
		agentSvc.SetCentralAuth(config.UpstreamUser, "/run/ironwatch/collector/victoriametrics_password", "/run/ironwatch/collector/victorialogs_password")
	}
	agentSvc.SetPackageSyslog(func(ctx context.Context) ([]logproc.Rule, []agentcfg.PackageSender, error) {
		rules, senders, err := extMgr.Syslog(ctx)
		out := make([]agentcfg.PackageSender, len(senders))
		for i, p := range senders {
			out[i] = agentcfg.PackageSender{SyslogHost: agentcfg.SyslogHost{Name: p.Name, Address: p.Address, Tenant: p.Tenant}, Collector: p.Collector}
		}
		return rules, out, err
	})
	sec, err := security.New(security.Config{
		IndexerURL: cfg.Wazuh.IndexerURL, IndexerUser: cfg.Wazuh.IndexerUser, IndexerPassword: cfg.Wazuh.IndexerPassword,
		IndexerCAFile: cfg.Wazuh.IndexerCAFile,
		APIURL:        cfg.Wazuh.APIURL, APIUser: cfg.Wazuh.User, APIPassword: cfg.Wazuh.Password, APIInsecureTLS: cfg.Wazuh.InsecureTLS,
	})
	if err != nil {
		return err
	}
	intel := threatintel.New()
	if u := os.Getenv("IRONWATCH_KEV_URL"); u != "" {
		intel.KEVURL = u
	}
	if u := os.Getenv("IRONWATCH_EPSS_URL"); u != "" {
		intel.EPSSURL = u
	}
	if u := os.Getenv("IRONWATCH_DEBIAN_TRACKER_URL"); u != "" {
		intel.DebianURL = u
	}
	if u := os.Getenv("IRONWATCH_EOL_URL"); u != "" {
		intel.EOLURL = u
	}
	refreshIntel := make(chan struct{}, 1)
	// firmware of extension devices against the NVD (only product names are sent; mirror and API key optional)
	nvd := firmware.NewNVD()
	if u := os.Getenv("IRONWATCH_NVD_URL"); u != "" {
		nvd.URL = u
	}
	nvd.APIKey = os.Getenv("IRONWATCH_NVD_API_KEY")
	fwMatcher := firmware.NewMatcher(st, nvd, log)
	extMgr.SetInventoryNotify(fwMatcher.Kick)
	engines := &platform{Client: upstream.New(cfg), security: sec, intel: intel, st: st}
	notifier := alerting.NewNotifier(st, v, notify.Options{
		Bundled: notify.Bundled{NtfyURL: cfg.NtfyURL, NtfyToken: cfg.NtfyToken},
		Dial:    guard.DialContext,
	}, log)
	engine := alerting.NewEngine(st, engines, notifier, log)
	api := server.New(server.Options{
		Engines:     engines,
		Data:        engines,
		Extensions:  extMgr,
		Security:    sec,
		ThreatIntel: intel,
		Firmware:    fwMatcher,
		RefreshThreatIntel: func() {
			select {
			case refreshIntel <- struct{}{}:
			default:
			}
		},
		Store:                   st,
		Log:                     log,
		CookieSecure:            cfg.CookieSecure,
		WazuhAdminPassword:      cfg.Wazuh.AdminPassword,
		WazuhEnrollmentPassword: cfg.Wazuh.EnrollmentPassword,
		NtfyAppPassword:         cfg.NtfyAppPassword,
		NtfyPublicURL:           cfg.NtfyPublicURL,
		NtfyPublicPort:          cfg.NtfyPublicPort,
		Notifier:                notifier,
		Vault:                   v,
		AgentModule:             agentSvc,
		AgentAuth:               agentSvc,
		RunnerDir:               cfg.RunnerDir,
		EngineLastRun:           engine.LastRun,
		NetGuard:                guard,
		MetricsAuth:             upstream.BasicAuthHeader(config.UpstreamUser, cfg.VictoriaMetricsPassword),
		LogsAuth:                upstream.BasicAuthHeader(config.UpstreamUser, cfg.VictoriaLogsPassword),
	})
	engines.extra = api.WatchdogComponent
	engines.updates = api.ExtensionUpdates
	engines.unknown = api.UnknownDevices
	engines.network = api.NetworkVulns
	if err := api.LoadIntegrations(ctx); err != nil {
		return err
	}
	if err := api.LoadNetworkGuard(ctx); err != nil {
		log.Warn("allowed internal targets not applied", "err", err)
	}
	if cfg.Wazuh.InsecureTLS {
		log.Warn("TLS verification for the Wazuh API is disabled (IRONWATCH_WAZUH_INSECURE_TLS)")
	}

	go purgeSessions(ctx, st, log)
	go runThreatIntel(ctx, intel, sec, st, refreshIntel, log)
	go purgeImageScans(ctx, st, agentSvc, log)
	go fwMatcher.Run(ctx)
	go api.RunScoreSnapshots(ctx)
	go api.RunGreenbone(ctx)
	go api.RunTopologyWalks(ctx)
	go extMgr.Run(ctx)
	go engine.Run(ctx, 30*time.Second)
	go (&reports.Mailer{St: st, Notifier: notifier, Log: log}).Run(ctx, 10*time.Minute)

	srv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           api.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      90 * time.Second, // "Test connection" via a site collector waits up to 45 s
		IdleTimeout:       60 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		log.Info("ironwatch-core listening", "addr", cfg.HTTPAddr, "version", version.Version, "wazuh", cfg.Wazuh.Configured())
		errCh <- srv.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
		log.Info("shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	}
	return nil
}

func purgeSessions(ctx context.Context, st *store.Store, log *slog.Logger) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if n, err := st.PurgeExpiredSessions(ctx); err != nil {
				log.Warn("session purge failed", "err", err)
			} else if n > 0 {
				log.Info("expired sessions purged", "count", n)
			}
		}
	}
}

// platform adds Ironwatch's own pseudo-components (the external watchdog) to the engine status.
type platform struct {
	*upstream.Client
	extra    func(context.Context) (upstream.ComponentStatus, bool)
	updates  func(context.Context) ([]alerting.ExtensionUpdate, error)
	unknown  func(context.Context) ([]alerting.UnknownDevice, error)
	network  func(context.Context) ([]alerting.NetworkHit, error)
	security *security.Client
	intel    *threatintel.Store
	st       *store.Store
}

// runThreatIntel loads CISA KEV, FIRST EPSS and the Debian security tracker shortly after start and then daily (hourly retries after errors).
func runThreatIntel(ctx context.Context, intel *threatintel.Store, sec *security.Client, st *store.Store, now <-chan struct{}, log *slog.Logger) {
	wait := 30 * time.Second
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		case <-now:
		}
		wait = 24 * time.Hour
		if !intel.Status().Enabled {
			continue
		}
		// CVEs of the security module (Wazuh), of the container images (Trivy on the agents), of the network
		// scans (Greenbone) and of device firmware
		var cves []string
		var err error
		if sec.Available() {
			cves, err = sec.CVEs(ctx)
		}
		if err == nil {
			var images []string
			if images, err = st.ImageCVEs(ctx); err == nil {
				cves = append(cves, images...)
			}
		}
		if err == nil {
			var fw []string
			if fw, err = st.FirmwareCVEs(ctx); err == nil {
				cves = append(cves, fw...)
			}
		}
		if err == nil {
			var network []string
			if network, err = st.GreenboneCVEs(ctx); err == nil {
				cves = append(cves, network...)
			}
		}
		if err == nil && len(cves) == 0 && !sec.Available() {
			// nothing to look up yet: look again soon (the first image or network findings also trigger a download)
			wait = time.Hour
			continue
		}
		if err == nil {
			err = intel.Refresh(ctx, cves)
		}
		if err != nil {
			log.Warn("threat intelligence update failed", "err", err)
			wait = time.Hour
			continue
		}
		status := intel.Status()
		log.Info("threat intelligence updated", "kev", status.KEVCount, "epss", status.EPSSCount)
	}
}

// purgeImageScans removes the image findings of systems whose agent was deleted or no longer has the module
// "Container image scanning" (their helper stops reporting, so the core has to notice), every 5 minutes.
func purgeImageScans(ctx context.Context, st *store.Store, agents *agentcfg.Service, log *slog.Logger) {
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		systems, err := st.ImageScanSystems(ctx)
		if err != nil {
			log.Warn("image scan cleanup failed", "err", err)
			continue
		}
		for _, sys := range systems {
			if _, ok, err := agents.ImageScanHours(ctx, sys[0], sys[1]); err != nil || ok {
				continue
			}
			if err := st.DeleteImageScans(ctx, sys[0], sys[1]); err != nil {
				log.Warn("image scan cleanup failed", "tenant", sys[0], "host", sys[1], "err", err)
				continue
			}
			log.Info("image findings removed (module unassigned or agent deleted)", "tenant", sys[0], "host", sys[1])
		}
	}
}

// EndOfLife feeds the alert rule "software out of support": every release with an announced end of support.
func (p *platform) EndOfLife(ctx context.Context) ([]alerting.EOLHit, error) {
	st := p.intel.Status()
	if !p.security.Available() || !p.WazuhEnabled() || !st.Enabled || st.EOLCount == 0 {
		return nil, nil
	}
	items, err := lifecycle.Evaluate(ctx, p.security, p.intel, nil, time.Now())
	if err != nil {
		return nil, err
	}
	var out []alerting.EOLHit
	for _, it := range items {
		if it.Lifecycle == nil || it.Lifecycle.DaysLeft == nil {
			continue
		}
		out = append(out, alerting.EOLHit{AgentID: it.AgentID, Agent: it.Agent, Subject: it.Subject(), DaysLeft: float64(*it.Lifecycle.DaysLeft)})
	}
	return out, nil
}

// ExploitedVulns feeds the alert rule "exploited vulnerability": KEV CVEs per system.
func (p *platform) ExploitedVulns(ctx context.Context) ([]security.AgentCVE, error) {
	if !p.security.Available() || !p.WazuhEnabled() || !p.intel.Status().Enabled || p.intel.Status().KEVCount == 0 {
		return nil, nil
	}
	all, err := p.security.CVEs(ctx)
	if err != nil {
		return nil, err
	}
	ids := p.intel.Exploited(all)
	if len(ids) == 0 {
		return nil, nil
	}
	list, _, err := p.security.Vulnerabilities(ctx, security.VulnQuery{IDs: ids, Limit: 500})
	if err != nil {
		return nil, err
	}
	var out []security.AgentCVE
	for _, v := range list {
		for i, a := range v.Agents {
			out = append(out, security.AgentCVE{AgentID: v.AgentIDs[i], Agent: a, CVE: v.ID, Score: v.Score})
		}
	}
	return out, nil
}

// ImageVulns feeds the alert rule "container image vulnerability": images of running containers with exploited
// (KEV) or critical, fixable vulnerabilities.
func (p *platform) ImageVulns(ctx context.Context) ([]alerting.ImageHit, error) {
	all, err := p.st.ImageCVEs(ctx)
	if err != nil || len(all) == 0 {
		return nil, err
	}
	var kevList []string
	if p.intel.Status().Enabled {
		kevList = p.intel.Exploited(all)
	}
	kev := map[string]bool{}
	for _, c := range kevList {
		kev[c] = true
	}
	// only what can alert, selected in the database: exploited, or critical with a fixed version
	findings, _, err := p.st.ImageFindings(ctx, store.ImageFindingQuery{RunningOnly: true, Alerting: true, KEV: kevList, Limit: 50000})
	if err != nil {
		return nil, err
	}
	return alerting.GroupImageFindings(findings, kev), nil
}

// FirmwareVulns feeds the alert rule "device firmware vulnerability": inventory items with exploited (KEV) or
// critical, fixable vulnerabilities.
func (p *platform) FirmwareVulns(ctx context.Context) ([]alerting.FirmwareHit, error) {
	all, err := p.st.FirmwareCVEs(ctx)
	if err != nil || len(all) == 0 {
		return nil, err
	}
	var kevList []string
	if p.intel.Status().Enabled {
		kevList = p.intel.Exploited(all)
	}
	kev := map[string]bool{}
	for _, c := range kevList {
		kev[c] = true
	}
	findings, _, err := p.st.FirmwareFindings(ctx, store.FirmwareFindingQuery{Alerting: true, KEV: kevList, Limit: 50000})
	if err != nil {
		return nil, err
	}
	return alerting.GroupFirmwareFindings(findings, kev), nil
}

// WazuhAgents ties security findings to tenants (alerting.AgentDirectory).
func (p *platform) WazuhAgents(ctx context.Context) ([]security.Agent, error) {
	if !p.security.Available() || !p.WazuhEnabled() {
		return nil, nil
	}
	return p.security.Agents(ctx)
}

// SecurityEvents feeds the alert rule "security event" (nil client = module not installed).
func (p *platform) SecurityEvents(ctx context.Context, minLevel int, since time.Time) ([]security.RuleHits, error) {
	if !p.security.Available() || !p.WazuhEnabled() {
		return nil, nil
	}
	return p.security.Recent(ctx, minLevel, since)
}

// ExtensionUpdates feeds the alert rule "extension update": installed packages with a newer catalog version.
func (p *platform) ExtensionUpdates(ctx context.Context) ([]alerting.ExtensionUpdate, error) {
	if p.updates == nil {
		return nil, nil
	}
	return p.updates(ctx)
}

// UnknownDevices feeds the alert rule "unknown device in network": devices found by network discovery that are
// neither monitored nor reviewed.
func (p *platform) UnknownDevices(ctx context.Context) ([]alerting.UnknownDevice, error) {
	if p.unknown == nil {
		return nil, nil
	}
	return p.unknown(ctx)
}

// NetworkVulns feeds the alert rule "network vulnerability": Greenbone findings on monitored systems.
func (p *platform) NetworkVulns(ctx context.Context) ([]alerting.NetworkHit, error) {
	if p.network == nil {
		return nil, nil
	}
	return p.network(ctx)
}

func (p *platform) Status(ctx context.Context) []upstream.ComponentStatus {
	st := p.Client.Status(ctx)
	if p.extra != nil {
		if c, ok := p.extra(ctx); ok {
			st = append(st, c)
		}
	}
	return st
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
