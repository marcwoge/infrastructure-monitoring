// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

// Package server exposes the core REST API.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"

	"ironwatch/internal/alerting"
	"ironwatch/internal/auth"
	"ironwatch/internal/extensions"
	"ironwatch/internal/firmware"
	"ironwatch/internal/netguard"
	"ironwatch/internal/store"
	"ironwatch/internal/threatintel"
	"ironwatch/internal/upstream"
	"ironwatch/internal/vault"
	"ironwatch/internal/version"
)

// Engines is the subset of upstream.Client the API needs (faked in tests).
type Engines interface {
	Status(ctx context.Context) []upstream.ComponentStatus
	SetWazuhEnabled(on bool)
}

type Options struct {
	Engines      Engines
	Store        *store.Store
	Log          *slog.Logger
	CookieSecure bool
	// WazuhAdminPassword is revealed to admins in the integrations settings.
	WazuhAdminPassword string
	// WazuhEnrollmentPassword lets Wazuh agents enroll; admins insert it into the install commands.
	WazuhEnrollmentPassword string
	// NtfyAppPassword is the subscriber login of the bundled ntfy server.
	NtfyAppPassword string
	NtfyPublicURL   string
	NtfyPublicPort  string
	Notifier        *alerting.Notifier
	Vault           *vault.Vault
	// AgentModule serves the agents' Alloy modules; it authenticates agents itself.
	AgentModule http.Handler
	// AgentAuth identifies agents and collectors by their token (for /agent/extensions).
	AgentAuth interface {
		Identify(r *http.Request) (tenant string, central bool, err error)
		AuthorizeCollector(r *http.Request, id string) (tenant string, err error)
		AuthorizeServer(r *http.Request, id string) (tenant string, err error)
		ImageScanHours(ctx context.Context, tenant, id string) (hours int, ok bool, err error)
	}
	// Data serves metrics and logs for the dashboard views (nil = views unavailable).
	Data DataSource
	// RunnerDir holds the binaries for collectors and watchdog (ironwatch-<name>-linux-<arch>).
	RunnerDir string
	// EngineLastRun reports when the alert engine last completed a cycle (for the watchdog).
	EngineLastRun func() time.Time
	// Extensions manages installed extension packages (nil = extensions unavailable).
	Extensions *extensions.Manager
	// MetricsAuth and LogsAuth are the Authorization header values for VictoriaMetrics and
	// VictoriaLogs. The ingest check returns them to the gateway, which forwards agent data with them
	// (empty = the engines run without authentication).
	MetricsAuth, LogsAuth string
	// NetGuard restricts the targets of package requests and notification channels (nil = none);
	// its allow-list is part of the extension settings.
	NetGuard *netguard.Guard
	// Security reads findings of the Wazuh security module (nil = not installed).
	Security SecuritySource
	// ThreatIntel knows which CVEs are exploited (KEV) and likely to be (EPSS); nil = not available.
	ThreatIntel *threatintel.Store
	// RefreshThreatIntel loads KEV/EPSS now (after the feature was switched on).
	RefreshThreatIntel func()
	// Firmware matches the device inventory of extension packages against the NVD; nil = not available.
	Firmware *firmware.Matcher
}

const (
	sessionCookie  = "ironwatch_session"
	sessionIdle    = 12 * time.Hour
	sessionMaxAge  = 7 * 24 * time.Hour
	csrfHeader     = "X-Requested-With"
	csrfValue      = "ironwatch"
	maxJSONBody    = 64 << 10
	tokenCacheTTL  = 30 * time.Second
	tenantHeader   = "X-Ironwatch-Tenant"
	clientIPHeader = "X-Ironwatch-Client-IP" // set by the gateway, see clientIP
	peerIPHeader   = "X-Ironwatch-Peer-IP"   // set by the gateway, see peerIP
	auditPageLimit = 200
	// accountLoginLimit failed password logins per user name in 15 minutes, across all addresses
	accountLoginLimit = 50
	// peerLoginLimit failed password logins in 15 minutes through one proxy, whatever client addresses it
	// reports: a backstop against password spraying with a forged X-Forwarded-For when the trusted proxies
	// are too wide (IRONWATCH_TRUSTED_PROXIES, default private_ranges). Only applies when the client
	// address came from X-Forwarded-For.
	peerLoginLimit = 100
)

type Server struct {
	opt      Options
	log      *slog.Logger
	started  time.Time
	throttle *auth.Throttle
	// accounts limits failed password logins per user name from all addresses together
	// (distributed guessing); more generous than throttle so a single client cannot lock others out quickly.
	accounts *auth.Throttle
	// peers limits failed password logins per proxy when the client address came from X-Forwarded-For
	peers *auth.Throttle
	// peerWarned is when the last "proxy throttled" warning was logged (unix seconds)
	peerWarned atomic.Int64
	// intelKick is when image findings last triggered a threat intelligence download (unix seconds)
	intelKick atomic.Int64

	mu       sync.Mutex
	requests map[requestKey]uint64

	tokenMu    sync.Mutex
	tokenCache map[string]cachedTenant

	wdMu      sync.Mutex
	wdContact watchdogContact

	// sums caches the SHA-256 of runner and watchdog for the installers
	sums sumCache

	// topo is the last topology map, shared by all users for a few seconds (see fullTopology)
	topo topologyCache

	// clockOffset shifts the time used for TOTP checks (tests only).
	clockOffset atomic.Int64

	oidcMu     sync.Mutex
	oidcProv   *oidc.Provider
	oidcIssuer string
	oidcUntil  time.Time

	policyMu    sync.Mutex
	policy      string
	policyUntil time.Time

	// postureMu guards the cached security score of all tenants (see posture_handlers.go)
	postureMu    sync.Mutex
	postureCache *postureData
	postureErr   error         // of the last computation
	postureRun   chan struct{} // closed when the running computation ends (nil = none running)
	// postureCompute replaces computePosture (tests only)
	postureCompute func(context.Context) (*postureData, error)
	// statusPages caches the rendered public status pages; publicLimit limits requests to them per client
	statusPages statusCache
	publicLimit *rateLimiter
	// routes lists the registered routes with their access level (route tests)
	routes []routeInfo
}

type routeInfo struct {
	pattern string
	access  access
}

type requestKey struct {
	route string
	code  int
}

type cachedTenant struct {
	slug    string
	expires time.Time
}

func New(o Options) *Server {
	return &Server{
		opt:         o,
		log:         o.Log,
		started:     time.Now(),
		throttle:    auth.NewThrottle(10, 15*time.Minute),
		accounts:    auth.NewThrottle(accountLoginLimit, 15*time.Minute),
		peers:       auth.NewThrottle(peerLoginLimit, 15*time.Minute),
		requests:    map[requestKey]uint64{},
		tokenCache:  map[string]cachedTenant{},
		publicLimit: newRateLimiter(publicRateLimit, time.Minute),
	}
}

// access levels for routes
type access int

const (
	public access = iota
	internal
	anyUser // any logged-in user, even with a pending password change
	portal  // customers (customer portal) and all staff roles
	viewer
	operator
	admin
)

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	s.routes = nil
	r := func(pattern string, a access, h http.HandlerFunc) {
		s.routes = append(s.routes, routeInfo{pattern, a})
		s.handle(mux, pattern, a, h)
	}

	r("GET /healthz", public, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok"))
	})
	r("GET /metrics", internal, s.metrics)
	r("GET /internal/ingest-auth", internal, s.ingestAuth)

	r("GET /api/v1/version", public, func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, http.StatusOK, version.Get()) })
	r("GET /api/v1/branding", public, s.getBranding)
	r("GET /api/v1/branding/{asset}", public, s.getBrandingAsset)

	r("POST /api/v1/auth/login", public, s.login)
	r("POST /api/v1/auth/logout", anyUser, s.logout)
	r("GET /api/v1/auth/me", anyUser, s.me)
	r("POST /api/v1/auth/password", anyUser, s.changePassword)
	r("POST /api/v1/auth/login/mfa", public, s.loginMFA)
	r("GET /api/v1/auth/oidc", public, s.oidcPublic)
	r("GET /api/v1/auth/oidc/start", public, s.oidcStart)
	r("GET /api/v1/auth/oidc/callback", public, s.oidcCallback)
	r("GET /api/v1/auth/totp", anyUser, s.getTOTP)
	r("POST /api/v1/auth/totp/setup", anyUser, s.setupTOTP)
	r("POST /api/v1/auth/totp/enable", anyUser, s.enableTOTP)
	r("POST /api/v1/auth/totp/disable", anyUser, s.disableTOTP)
	r("POST /api/v1/auth/totp/recovery-codes", anyUser, s.regenerateRecoveryCodes)

	r("GET /api/v1/status", viewer, s.status)
	r("GET /api/v1/hosts", viewer, s.hosts)
	r("DELETE /api/v1/hosts/{id}", admin, s.deleteHost)
	r("GET /api/v1/hosts/{id}/detail", viewer, s.hostDetail)
	r("GET /api/v1/hosts/{id}/dependency", viewer, s.hostDependency)
	r("PUT /api/v1/hosts/{id}/parent", admin, s.setHostParent)
	r("GET /api/v1/hosts/{id}/security", viewer, s.hostSecurity)
	r("GET /api/v1/hosts/{id}/web", viewer, s.hostWeb)
	r("GET /api/v1/security/overview", viewer, s.securityOverview)
	r("GET /api/v1/security/events", viewer, s.securityEvents)
	r("GET /api/v1/security/vulnerabilities", viewer, s.securityVulnerabilities)
	r("GET /api/v1/security/lifecycle", viewer, s.securityLifecycle)
	r("GET /api/v1/security/score", viewer, s.securityScore)
	r("GET /api/v1/security/score/history", viewer, s.securityScoreHistory)
	r("GET /api/v1/security/compliance", viewer, s.securityCompliance)
	// container image scanning (Trivy on the agents; independent of the Wazuh module)
	r("GET /api/v1/security/images", viewer, s.listImages)
	r("GET /api/v1/security/images/vulnerabilities", viewer, s.imageVulnerabilities)
	r("GET /api/v1/security/images/{id}/sbom", viewer, s.imageSBOM)
	// network vulnerability scans (Greenbone / OpenVAS)
	r("GET /api/v1/security/network", viewer, s.networkVulnerabilities)
	r("GET /api/v1/hosts/{id}/images", viewer, s.hostImages)
	r("GET /api/v1/security/firmware", viewer, s.listFirmware)
	r("GET /api/v1/security/firmware/vulnerabilities", viewer, s.firmwareVulnerabilities)
	r("GET /api/v1/hosts/{id}/firmware", viewer, s.hostFirmware)
	r("GET /api/v1/overview", viewer, s.overview)
	r("GET /api/v1/checks/status", viewer, s.checksStatus)
	// availability reports are made for customers: also in the customer portal (tenant restriction applies)
	r("GET /api/v1/reports/availability", portal, s.availabilityReport)
	r("GET /api/v1/reports/availability/pdf", portal, s.availabilityReportPDF)
	// customer portal: read-only view of the user's tenants, built only from what customers may see
	r("GET /api/v1/portal/overview", portal, s.portalOverview)
	r("GET /api/v1/logs/search", viewer, s.searchLogs)
	r("GET /api/v1/logs/facets", viewer, s.logFacets)
	r("GET /api/v1/logs/context", viewer, s.logContext)
	r("GET /api/v1/logs/unknown-senders", viewer, s.unknownSenders)
	r("GET /api/v1/logs/saved", viewer, s.listSavedSearches)
	r("POST /api/v1/logs/saved", viewer, s.saveSearch)
	r("DELETE /api/v1/logs/saved/{id}", viewer, s.deleteSavedSearch)

	r("GET /install/{file}", public, s.install)
	r("GET /api/v1/agents", admin, s.listAgents)
	r("DELETE /api/v1/agents/{id}", admin, s.deleteAgent)
	r("POST /api/v1/agents/{id}/reset-binding", admin, s.resetAgentBinding)
	r("GET /api/v1/settings/agent-keys", admin, s.getAgentKeySettings)
	r("PUT /api/v1/settings/agent-keys", admin, s.putAgentKeySettings)
	r("POST /api/v1/agents/{id}/monitor", admin, s.monitorService)
	r("GET /api/v1/agent-profiles", admin, s.listProfiles)
	r("POST /api/v1/agent-profiles", admin, s.saveProfile)
	r("PUT /api/v1/agent-profiles/{id}", admin, s.saveProfile)
	r("DELETE /api/v1/agent-profiles/{id}", admin, s.deleteProfile)
	r("GET /api/v1/devices", admin, s.listDevices)
	r("POST /api/v1/devices", admin, s.saveDevice)
	r("PUT /api/v1/devices/{id}", admin, s.saveDevice)
	r("DELETE /api/v1/devices/{id}", admin, s.deleteDevice)
	r("GET /api/v1/settings/syslog", admin, s.getSyslogSettings)
	r("PUT /api/v1/settings/syslog", admin, s.putSyslogSettings)
	r("GET /api/v1/checks", admin, s.listChecks)
	r("POST /api/v1/checks", admin, s.saveCheck)
	r("PUT /api/v1/checks/{id}", admin, s.saveCheck)
	r("DELETE /api/v1/checks/{id}", admin, s.deleteCheck)

	r("GET /api/v1/dashboards", viewer, s.listDashboards)
	r("GET /api/v1/dashboards/meta", viewer, s.dashboardMeta)
	r("POST /api/v1/dashboards", operator, s.createDashboard)
	r("POST /api/v1/dashboards/preview", operator, s.previewDashboard)
	r("POST /api/v1/dashboards/import", operator, s.importDashboard)
	r("GET /api/v1/dashboards/{id}", viewer, s.getDashboard)
	r("PUT /api/v1/dashboards/{id}", operator, s.updateDashboard)
	r("DELETE /api/v1/dashboards/{id}", operator, s.deleteDashboard)
	r("GET /api/v1/dashboards/{id}/data", viewer, s.dashboardData)
	r("GET /api/v1/dashboards/{id}/export", viewer, s.exportDashboard)

	r("GET /api/v1/extensions/views", viewer, s.extensionViews)
	r("GET /api/v1/extensions/{id}/dashboards/{dash}", viewer, s.extensionDashboard)
	r("GET /api/v1/extensions", admin, s.listExtensions)
	r("POST /api/v1/extensions", admin, s.installExtension)
	r("POST /api/v1/extensions/preview", admin, s.previewExtension)
	r("PATCH /api/v1/extensions/{id}", admin, s.updateExtension)
	r("DELETE /api/v1/extensions/{id}", admin, s.deleteExtension)
	r("GET /api/v1/extensions/{id}/manifest", admin, s.downloadExtension)
	r("GET /api/v1/extension-catalog", admin, s.extensionCatalog)
	r("POST /api/v1/extension-catalog/{id}/install", admin, s.installFromCatalog)
	r("POST /api/v1/extension-catalog/{id}/preview", admin, s.previewFromCatalog)
	r("PUT /api/v1/settings/extensions", admin, s.putExtensionSettings)
	r("GET /api/v1/extension-instances", admin, s.listExtensionInstances)
	r("POST /api/v1/extension-instances", admin, s.saveExtensionInstance)
	r("PUT /api/v1/extension-instances/{id}", admin, s.saveExtensionInstance)
	r("DELETE /api/v1/extension-instances/{id}", admin, s.deleteExtensionInstance)
	r("POST /api/v1/extension-instances/test", admin, s.testExtensionInstance)

	r("GET /api/v1/discovery/sites", admin, s.listDiscoverySites)
	r("POST /api/v1/discovery/sites", admin, s.saveDiscoverySite)
	r("PUT /api/v1/discovery/sites/{id}", admin, s.saveDiscoverySite)
	r("DELETE /api/v1/discovery/sites/{id}", admin, s.deleteDiscoverySite)
	r("POST /api/v1/discovery/sites/{id}/run", admin, s.runDiscoverySite)
	r("POST /api/v1/discovery/sites/{id}/acknowledge", admin, s.acknowledgeDiscoverySite)
	r("GET /api/v1/discovery/devices", viewer, s.listDiscovered)
	r("GET /api/v1/greenbone/connections", admin, s.listGreenbone)
	r("POST /api/v1/greenbone/connections", admin, s.saveGreenbone)
	r("PUT /api/v1/greenbone/connections/{id}", admin, s.saveGreenbone)
	r("DELETE /api/v1/greenbone/connections/{id}", admin, s.deleteGreenbone)
	r("POST /api/v1/greenbone/connections/{id}/run", admin, s.runGreenbone)
	r("GET /api/v1/topology", viewer, s.getTopology)
	r("PUT /api/v1/topology/positions", operator, s.saveTopologyPositions)
	r("POST /api/v1/topology/links", operator, s.createTopologyLink)
	r("DELETE /api/v1/topology/links/{id}", operator, s.deleteTopologyLink)
	r("POST /api/v1/topology/suggestions/dismiss", admin, s.dismissTopologySuggestion)
	r("PUT /api/v1/discovery/devices/{id}", operator, s.setDiscoveredStatus)

	r("GET /api/v1/alerts", viewer, s.listAlerts)
	r("POST /api/v1/alerts/{id}/ack", operator, s.ackAlert)
	r("POST /api/v1/incidents/{id}/ack", operator, s.ackIncident)
	r("PUT /api/v1/incidents/{id}/public-message", operator, s.setIncidentPublicMessage)
	r("GET /api/v1/maintenance", viewer, s.listMaintenance)
	r("POST /api/v1/maintenance", operator, s.createMaintenance)
	r("GET /api/v1/services", viewer, s.listServices)
	r("PUT /api/v1/services/ignore", operator, s.setServiceIgnored)
	r("DELETE /api/v1/maintenance/{id}", operator, s.deleteMaintenance)
	r("GET /api/v1/alert-rules", viewer, s.listRules)
	r("PUT /api/v1/alert-rules/{kind}", admin, s.updateRule)
	r("GET /api/v1/log-rules", admin, s.listLogRules)
	r("POST /api/v1/log-rules", admin, s.createLogRule)
	r("POST /api/v1/log-rules/test", admin, s.testLogRule)
	r("PUT /api/v1/log-rules/{id}", admin, s.updateLogRule)
	r("DELETE /api/v1/log-rules/{id}", admin, s.deleteLogRule)
	r("GET /api/v1/log-processing", admin, s.listLogProcessing)
	r("POST /api/v1/log-processing", admin, s.createLogProcessing)
	r("POST /api/v1/log-processing/test", admin, s.testLogProcessing)
	r("PUT /api/v1/log-processing/{id}", admin, s.updateLogProcessing)
	r("DELETE /api/v1/log-processing/{id}", admin, s.deleteLogProcessing)

	r("GET /api/v1/notification-channels", admin, s.listChannels)
	r("POST /api/v1/notification-channels", admin, s.createChannel)
	r("PUT /api/v1/notification-channels/{id}", admin, s.updateChannel)
	r("DELETE /api/v1/notification-channels/{id}", admin, s.deleteChannel)
	r("POST /api/v1/notification-channels/{id}/test", admin, s.testChannel)
	r("GET /api/v1/settings/notifications", admin, s.getNotificationSettings)
	r("PUT /api/v1/settings/notifications", admin, s.putNotificationSettings)
	r("POST /api/v1/settings/notifications/ntfy-app", admin, s.revealNtfyApp)

	r("GET /api/v1/users", admin, s.listUsers)
	r("POST /api/v1/users", admin, s.createUser)
	r("PATCH /api/v1/users/{id}", admin, s.updateUser)
	r("POST /api/v1/users/{id}/reset-password", admin, s.resetPassword)
	r("DELETE /api/v1/users/{id}", admin, s.deleteUser)
	r("DELETE /api/v1/users/{id}/totp", admin, s.resetUserTOTP)
	r("GET /api/v1/settings/oidc", admin, s.getOIDCSettings)
	r("PUT /api/v1/settings/oidc", admin, s.putOIDCSettings)
	r("POST /api/v1/settings/oidc/test", admin, s.testOIDC)
	r("GET /api/v1/settings/ldap", admin, s.getLDAPSettings)
	r("PUT /api/v1/settings/ldap", admin, s.putLDAPSettings)
	r("POST /api/v1/settings/ldap/test", admin, s.testLDAP)
	r("GET /api/v1/settings/security", admin, s.getSecurity)
	r("PUT /api/v1/settings/security", admin, s.putSecurity)

	r("GET /api/v1/tenants", admin, s.listTenants)
	r("POST /api/v1/tenants", admin, s.createTenant)
	r("PATCH /api/v1/tenants/{id}", admin, s.renameTenant)
	r("DELETE /api/v1/tenants/{id}", admin, s.deleteTenant)
	r("GET /api/v1/report-settings", admin, s.listReportSettings)
	r("PUT /api/v1/report-settings/{id}", admin, s.putReportSettings)
	r("POST /api/v1/report-settings/{id}/send", admin, s.sendReport)
	r("GET /api/v1/agent-tokens", admin, s.listAgentTokens)
	r("POST /api/v1/agent-tokens", admin, s.createAgentToken)
	r("DELETE /api/v1/agent-tokens/{id}", admin, s.revokeAgentToken)

	r("GET /api/v1/status-pages", admin, s.listStatusPages)
	r("GET /api/v1/status-pages/objects", admin, s.statusPageObjects)
	r("POST /api/v1/status-pages", admin, s.createStatusPage)
	r("PUT /api/v1/status-pages/{id}", admin, s.updateStatusPage)
	r("DELETE /api/v1/status-pages/{id}", admin, s.deleteStatusPage)
	r("POST /api/v1/status-pages/{id}/rotate-slug", admin, s.rotateStatusPageSlug)
	r("GET /api/v1/status-pages/{id}/preview", admin, s.previewStatusPage)
	r("PUT /api/v1/status-pages/{id}/logo", admin, s.putStatusPageLogo)
	r("DELETE /api/v1/status-pages/{id}/logo", admin, s.deleteStatusPageLogo)
	// public status pages: no login, only enabled pages, rate-limited and cached (statuspages_handlers.go)
	r("GET /api/v1/public/status/{slug}", public, s.publicStatusPage)
	r("GET /api/v1/public/status/{slug}/logo", public, s.publicStatusLogo)

	r("GET /api/v1/settings/branding", admin, s.getBrandingSettings)
	r("PUT /api/v1/settings/branding", admin, s.putBrandingSettings)
	r("PUT /api/v1/settings/branding/{asset}", admin, s.putBrandingAsset)
	r("DELETE /api/v1/settings/branding/{asset}", admin, s.deleteBrandingAsset)
	r("GET /api/v1/settings/integrations", admin, s.getIntegrations)
	r("PUT /api/v1/settings/integrations", admin, s.putIntegrations)
	r("POST /api/v1/settings/integrations/wazuh/credentials", admin, s.revealWazuhCredentials)
	r("POST /api/v1/settings/integrations/wazuh/enrollment-password", admin, s.revealWazuhEnrollmentPassword)
	r("GET /api/v1/audit", admin, s.listAudit)
	r("GET /api/v1/settings/watchdog", admin, s.getWatchdog)
	r("PUT /api/v1/settings/watchdog", admin, s.putWatchdog)
	r("POST /api/v1/settings/watchdog/token", admin, s.createWatchdogToken)
	// the watchdog authenticates with its own token
	r("GET /watchdog/status", public, s.watchdogStatus)
	r("GET /watchdog/config", public, s.watchdogConfig)
	r("GET /install/watchdog/{arch}", public, s.watchdogBinary)

	if s.opt.AgentModule != nil {
		// agents authenticate with their token in the handler (no session)
		r("GET /agent/module", public, s.opt.AgentModule.ServeHTTP)
	}
	if s.opt.AgentAuth != nil {
		// site collectors running extension packages (token checked in the handlers)
		r("GET /agent/extensions", public, s.collectorConfig)
		r("POST /agent/extensions/results", public, s.collectorResults)
		r("GET /agent/extensions/jobs", public, s.collectorJobs)
		r("POST /agent/extensions/jobs/{job}", public, s.collectorJobResult)
		// network discovery on site collectors (token and agent key checked in the handlers)
		r("POST /agent/discovery/claim", public, s.collectorDiscoveryClaim)
		r("POST /agent/discovery/report", public, s.collectorDiscoveryReport)
		// Greenbone reports read by site collectors (token and agent key checked in the handlers)
		r("POST /agent/greenbone/claim", public, s.collectorGreenboneClaim)
		r("POST /agent/greenbone/report", public, s.collectorGreenboneReport)
		// neighbour walks (LLDP, CDP) of the devices of site collectors (token and agent key checked in the handlers)
		r("POST /agent/topology/claim", public, s.collectorTopologyClaim)
		r("POST /agent/topology/report", public, s.collectorTopologyReport)
		r("GET /install/runner/{arch}", public, s.runnerBinary)
		// installers: Wazuh agent group of the token's tenant (token checked in the handler)
		r("GET /agent/wazuh", public, s.agentWazuh)
		// image scan helper of Linux agents (token and agent key checked in the handlers)
		r("POST /agent/images", public, s.agentImages)
		r("POST /agent/images/report", public, s.agentImageReport)
		r("POST /agent/images/sbom", public, s.agentImageSBOM)
	}

	// GET only, so other methods on known routes still get 405 from the mux
	r("GET /", public, func(w http.ResponseWriter, _ *http.Request) { apiError(w, http.StatusNotFound, "not_found", "") })
	return mux
}

type ctxKey int

const (
	userKey ctxKey = iota
	sessionKey
)

func currentUser(r *http.Request) store.User { return r.Context().Value(userKey).(store.User) }

func sessionHash(r *http.Request) []byte {
	h, _ := r.Context().Value(sessionKey).([]byte)
	return h
}

func roleAllows(role store.Role, a access) bool {
	rank := map[store.Role]int{store.RoleCustomer: 1, store.RoleViewer: 2, store.RoleOperator: 3, store.RoleAdmin: 4}
	need, ok := map[access]int{anyUser: 0, portal: 1, viewer: 2, operator: 3, admin: 4}[a]
	if !ok {
		return false // unknown access level: closed
	}
	return rank[role] >= need
}

// handle registers a route with access control, CSRF protection, logging and counting.
func (s *Server) handle(mux *http.ServeMux, pattern string, a access, h http.HandlerFunc) {
	mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		start := time.Now()
		defer func() {
			s.mu.Lock()
			s.requests[requestKey{pattern, rec.status}]++
			s.mu.Unlock()
			if a != internal && pattern != "GET /healthz" {
				s.log.Debug("request", "method", r.Method, "path", r.URL.Path, "status", rec.status, "duration", time.Since(start))
			}
		}()

		if r.Method != http.MethodGet && r.Method != http.MethodHead && a != internal {
			// Custom header cannot be set cross-site without CORS; together with
			// SameSite=Strict cookies this blocks CSRF.
			if r.Header.Get(csrfHeader) != csrfValue {
				apiError(rec, http.StatusForbidden, "csrf", "missing "+csrfHeader+" header")
				return
			}
		}

		switch a {
		case public, internal:
			h(rec, r)
			return
		}

		cookie, err := r.Cookie(sessionCookie)
		if err != nil || cookie.Value == "" {
			apiError(rec, http.StatusUnauthorized, "unauthenticated", "")
			return
		}
		hash := auth.HashToken(cookie.Value)
		user, err := s.opt.Store.SessionUser(r.Context(), hash, sessionIdle, sessionMaxAge)
		if errors.Is(err, store.ErrNotFound) {
			s.clearCookie(rec, r)
			apiError(rec, http.StatusUnauthorized, "unauthenticated", "")
			return
		}
		if err != nil {
			s.internalError(rec, err)
			return
		}
		if user.MustChangePassword && a != anyUser {
			apiError(rec, http.StatusForbidden, "password_change_required", "")
			return
		}
		if err := s.withMFAState(r.Context(), &user); err != nil {
			s.internalError(rec, err)
			return
		}
		if user.MFASetupRequired && a != anyUser {
			apiError(rec, http.StatusForbidden, "mfa_setup_required", "")
			return
		}
		if !roleAllows(user.Role, a) {
			apiError(rec, http.StatusForbidden, "forbidden", "")
			return
		}
		ctx := context.WithValue(r.Context(), userKey, user)
		ctx = context.WithValue(ctx, sessionKey, hash)
		h(rec, r.WithContext(ctx))
	})
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"checkedAt":  time.Now().UTC(),
		"components": s.opt.Engines.Status(r.Context()),
	})
}

// metrics renders Prometheus text format for self-monitoring.
func (s *Server) metrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	v := version.Get()
	fmt.Fprintf(w, "# HELP ironwatch_build_info Build information.\n# TYPE ironwatch_build_info gauge\n")
	fmt.Fprintf(w, "ironwatch_build_info{version=%q,commit=%q} 1\n", v.Version, v.Commit)
	fmt.Fprintf(w, "# HELP ironwatch_uptime_seconds Seconds since process start.\n# TYPE ironwatch_uptime_seconds gauge\n")
	fmt.Fprintf(w, "ironwatch_uptime_seconds %d\n", int64(time.Since(s.started).Seconds()))
	fmt.Fprintf(w, "# HELP ironwatch_http_requests_total HTTP requests by route and status.\n# TYPE ironwatch_http_requests_total counter\n")

	s.mu.Lock()
	keys := make([]requestKey, 0, len(s.requests))
	for k := range s.requests {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].route != keys[j].route {
			return keys[i].route < keys[j].route
		}
		return keys[i].code < keys[j].code
	})
	for _, k := range keys {
		fmt.Fprintf(w, "ironwatch_http_requests_total{route=%q,code=\"%d\"} %d\n", k.route, k.code, s.requests[k])
	}
	s.mu.Unlock()
}

// ---------- helpers ----------

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

// Unwrap lets http.ResponseController reach the connection (deadlines, flushing).
func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// apiError writes {"error": code, "message": msg}. Codes are stable and translated by the UI.
func apiError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]string{"error": code, "message": msg})
}

func fieldError(w http.ResponseWriter, field, msg string) {
	writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "invalid", "field": field, "message": msg})
}

func (s *Server) internalError(w http.ResponseWriter, err error) {
	s.log.Error("internal error", "err", err)
	apiError(w, http.StatusInternalServerError, "internal", "")
}

func decodeJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(io.LimitReader(r.Body, maxJSONBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		apiError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return false
	}
	return true
}

// clientIP returns the address of the client (login throttling, sessions, audit log).
//
// The gateway (web/Caddyfile) determines it from the connection, walking X-Forwarded-For only through
// trusted proxies (trusted_proxies_strict), and always overwrites clientIPHeader with it. X-Forwarded-For
// itself is never used here: its first entry is whatever the client sent, so trusting it would let
// anybody pick a new address per request and bypass the login throttle or forge audit entries.
func clientIP(r *http.Request) string {
	if ip, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get(clientIPHeader))); err == nil {
		return ip.Unmap().String()
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// peerIP returns the address the gateway received the request from (the reverse proxy, or the client
// itself), falling back to clientIP when the header is missing (core reached without the gateway).
func peerIP(r *http.Request) string {
	if ip, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get(peerIPHeader))); err == nil {
		return ip.Unmap().String()
	}
	return clientIP(r)
}

// audit records an admin action; failures are logged but never block the request.
func (s *Server) audit(r *http.Request, action, target string, details map[string]any) {
	var uid *int64
	actor := ""
	if u, ok := r.Context().Value(userKey).(store.User); ok {
		uid, actor = &u.ID, u.Username
	}
	if err := s.opt.Store.Audit(r.Context(), uid, actor, action, target, details, clientIP(r)); err != nil {
		s.log.Error("audit log write failed", "err", err, "action", action)
	}
}
