// SPDX-License-Identifier: AGPL-3.0-only
import { url } from "./base";
import type { MetricRef, PanelDef } from "./dashEdit";

export type ContainerRow = {
  name: string;
  image: string;
  project?: string;
  service?: string;
  running: boolean;
  cpuPct: number | null;
  memoryBytes: number | null;
  memoryLimitBytes: number | null;
  startedAt: number | null;
  lastSeen: number | null;
};

// ---------- security module (Wazuh) ----------
export type SecLevel = "low" | "medium" | "high" | "critical";
export type VulnSeverity = "critical" | "high" | "medium" | "low" | "pending";
export type SecEvent = {
  time: string;
  agent: string;
  level: number;
  severity: SecLevel;
  ruleId: string;
  description: string;
  groups?: string[];
  mitre?: string[];
  tactics?: string[];
  location?: string;
  fullLog?: string;
  hostId?: number;
};
export type SecAgent = {
  agent: string;
  hostId?: number;
  tenant?: string;
  id: string;
  name: string;
  status: string;
  version: string;
  os: string;
  ip: string;
  lastKeepAlive: string;
  events: Partial<Record<SecLevel, number>>;
  vulns: Partial<Record<VulnSeverity, number>>;
};
/** Threat intelligence for one CVE: CISA KEV (exploited in the wild) and FIRST EPSS (exploit probability). */
export type ThreatIntelInfo = {
  kev: boolean;
  kevAdded?: string;
  kevDue?: string;
  ransomware?: boolean;
  kevName?: string;
  epss: number;
  epssPercentile: number;
  epssScored?: boolean;
};
export type ThreatIntelStatus = {
  enabled: boolean;
  kevCount: number;
  kevDate?: string;
  epssCount: number;
  epssDate?: string;
  debianCount?: number;
  eolCount?: number;
  eolDate?: string;
  updatedAt?: string;
  error?: string;
  errorSince?: string;
};
/** Support state of a product release (endoflife.date). */
export type Lifecycle = {
  product: string;
  productLabel: string;
  cycle: string;
  cycleLabel: string;
  eol?: string;
  status: "eol" | "soon" | "supported";
  daysLeft: number | null;
  latest?: string;
  lts?: boolean;
};
/** Operating system or tracked software release of one system. */
export type LifecycleItem = {
  agent: string;
  hostId?: number;
  tenant?: string;
  kind: "os" | "software";
  name: string;
  version: string;
  lifecycle: Lifecycle | null;
};
/** State of a CVE in one Debian release according to the Debian security tracker. */
/** Whether a fixed version of a package exists (vendor data or NVD via Wazuh). */
export type Remedy = { package: string; status: "fixed" | "open" | "unknown"; version?: string };
export type DebianFix = {
  release: string;
  package: string;
  status: "fixed" | "open" | "notAffected" | "undetermined";
  fixedVersion?: string;
  urgency?: string;
  noDsa?: string;
};
export type SecRule = { ruleId: string; description: string; level: number; count: number; agents: number };
export type ScoreDeduction = { category: string; points: number; count: number; capped: boolean; items?: string[]; link?: string };
export type ScoreSystem = {
  tenant: string;
  host: string;
  hostId?: number;
  agentId?: string;
  agentStatus?: string;
  sca?: { id: string; name: string; pass: number; fail: number; score: number }[];
  score: number;
  deductions: ScoreDeduction[];
};
export type ScoreCoverage = { wazuh: boolean; sca: boolean; kev: boolean; epss: boolean; eol: boolean; images: boolean; firmware?: boolean; network?: boolean; partial?: boolean; incomplete?: boolean };
export type SecurityScore = {
  tenants: { tenant: string; score: number | null; systems: number }[];
  computedAt: string;
  weights: Record<string, { per: number; cap: number }>;
  epss: number;
  tenant?: { tenant: string; score: number | null; systems: ScoreSystem[]; deductions: ScoreDeduction[] };
  coverage?: ScoreCoverage;
};
export type ScoreSnapshot = { tenant: string; host?: string; day: string; score: number; systems?: number; deductions: Record<string, number> };
export type SignalStatus = "ok" | "findings" | "partial" | "no_data" | "not_covered";
export type ComplianceControl = { id: string; title: Record<string, string>; status: SignalStatus; signals: { id: string; status: SignalStatus; count: number }[] };
export type Compliance = {
  tenants: string[];
  tenant?: string;
  coverage?: ScoreCoverage;
  frameworks: { id: string; name: string; controls: ComplianceControl[] }[];
};

export type SecurityOverview = {
  range: string;
  events: { total: number; bySeverity: Partial<Record<SecLevel, number>>; times: number[]; series: Record<SecLevel, number[]>; topRules: SecRule[] };
  recent: SecEvent[];
  agents: SecAgent[];
  status: Record<string, number>;
  vulns: Partial<Record<VulnSeverity, number>>;
  topRules: SecRule[];
  /** null = threat intelligence off or not loaded yet */
  exploited?: { cves: number; systems: number } | null;
  /** systems with ended support / support ending soon; null = no lifecycle data */
  lifecycle?: { eol: number; soon: number } | null;
  intel?: ThreatIntelStatus;
};
export type SecVuln = {
  id: string;
  severity: VulnSeverity;
  score: number;
  packages: string[];
  agents: string[];
  reference?: string;
  published?: string;
  systems: { agent: string; hostId?: number; tenant?: string }[];
  intel?: ThreatIntelInfo;
  /** Debian tracker state per Debian release of the affected systems (missing for other systems) */
  fix?: DebianFix[];
  /** fixed version per package from Wazuh's vulnerability feed (all platforms) */
  remedy?: Remedy[];
};
/** Device firmware (inventory of extension packages, matched against the NVD). */
export type FirmwareStatus = "pending" | "assessed" | "no_cpe" | "unknown_product" | "unparsed" | "unavailable" | "disabled";
export type FirmwareKind = "firmware" | "os" | "bios" | "bmc" | "software";
export type InventoryItem = {
  id: number;
  tenant: string;
  host: string;
  hostId?: number;
  extension: string;
  kind: FirmwareKind;
  component: string;
  vendor: string;
  product: string;
  model: string;
  version: string;
  serial: string;
  hardware: string;
  firstSeen: string;
  lastSeen: string;
  versionSince: string;
  /** reported by the instance's last poll (false: renamed or gone, no longer alerting) */
  current: boolean;
  status: FirmwareStatus;
  matchedCpe?: string;
  matchVersion?: string;
  incomplete: boolean;
  /** the NVD data used is outdated (downloads failed for days) */
  stale: boolean;
  assessedAt: string | null;
  vulns: Partial<Record<VulnSeverity, number>>;
  /** possibly affected: the NVD entry depends on a hardware model or product that cannot be checked */
  possible: number;
  fixable: number;
  exploited: string[];
};
export type FirmwareVuln = {
  id: string;
  severity: VulnSeverity;
  score: number;
  fixed?: string;
  title?: string;
  published?: string;
  source: string;
  possible?: boolean;
  item: InventoryItem;
  intel?: ThreatIntelInfo;
};
export type FirmwareMatching = { enabled: boolean; apiKey: boolean; products: number; loaded: number; failed: number; stale: number; items: number; lastRun?: string; error?: string };
export type FirmwareChange = { component: string; previous: string; version: string; changedAt: string };
/** Container image scanning (Trivy on the agents): state of a system's helper. */
export type ImageScanStatus = "ok" | "trivy_missing" | "docker_missing";
export type ImageHost = { tenant: string; host: string; hostId?: number; status: ImageScanStatus; trivyVersion?: string; reportedAt: string; images: number };
export type ContainerImage = {
  id: number;
  tenant: string;
  host: string;
  hostId?: number;
  imageId: string;
  tags: string[];
  digests: string[];
  containers: { name: string; running: boolean }[];
  running: boolean;
  lastSeen: string;
  scannedAt: string | null;
  scanError?: "timeout" | "failed";
  os?: string;
  trivyVersion?: string;
  sbomComponents: number;
  hasSbom: boolean;
  vulns: Partial<Record<VulnSeverity, number>>;
  /** vulnerabilities with a fixed version */
  fixable: number;
};
/** One vulnerability of one image, with the same intel as the security module's findings. */
export type ImageVuln = {
  id: string;
  package: string;
  installed: string;
  fixed?: string;
  severity: VulnSeverity;
  score: number;
  title?: string;
  reference?: string;
  published?: string;
  image: ContainerImage;
  intel?: ThreatIntelInfo;
};
/** A result of a Greenbone / OpenVAS network scan, matched to a monitored system when one has its address or name. */
export type NetworkVuln = {
  id: number;
  connection: number;
  connectionName: string;
  ip: string;
  port: string;
  oid: string;
  hostname: string;
  name: string;
  severity: VulnSeverity;
  score: number;
  qod: number;
  cves: string[];
  exploitedCves?: string[];
  solution: string;
  solutionType: string;
  task: string;
  firstSeen: string;
  lastSeen: string;
  tenant: string;
  /** "" = no monitored system matched */
  systemKind: "" | "host" | "device" | "extension";
  systemId: number;
  system: string;
  site: string;
  ambiguous: boolean;
  intel?: ThreatIntelInfo;
};
export type NetworkScanStatus = { id: number; name: string; tenant: string; lastSuccessAt: string | null; failing: boolean; results: number; truncated: boolean };
export type GreenboneReport = { taskId: string; task: string; reportId: string; time: string; results: number };
export type GreenboneConnection = {
  id: number;
  name: string;
  tenantId: number | null;
  tenant: string;
  collector: string;
  address: string;
  verifyTls: boolean;
  ca: string;
  hasCredentials: boolean;
  username: string;
  taskFilter: string;
  minQod: number;
  intervalMinutes: number;
  enabled: boolean;
  runRequested: boolean;
  running: boolean;
  lastRunAt: string | null;
  lastSuccessAt: string | null;
  lastError: string;
  gmpVersion: string;
  lastReports: GreenboneReport[];
  lastResults: number;
  truncated: boolean;
};
export type GreenboneInput = {
  name: string;
  tenant?: string;
  collector?: string;
  address: string;
  verifyTls: boolean;
  ca: string;
  username: string;
  /** "" keeps the stored password */
  password: string;
  taskFilter: string;
  minQod: number;
  intervalMinutes: number;
  enabled: boolean;
};
export const imageSbomURL = (id: number) => url(`/api/v1/security/images/${id}/sbom`);
export type HostSecurity = {
  available: boolean;
  agent?: { id: string; name: string; status: string; version: string; os: string; lastKeepAlive: string } | null;
  vulns?: Partial<Record<VulnSeverity, number>>;
  events?: Partial<Record<SecLevel, number>>;
  recent?: SecEvent[];
  exploited?: string[] | null;
  lifecycle?: LifecycleItem[] | null;
};

export type Branding = {
  productName: string;
  companyName: string;
  logoUrl: string;
  logoDarkUrl?: string;
  faviconUrl: string;
  colors: { primary: string; accent: string };
  supportUrl?: string;
  imprintUrl?: string;
  privacyUrl?: string;
  defaultLocale: string;
};

export type BrandingSettings = {
  productName: string;
  companyName: string;
  primaryColor: string;
  accentColor: string;
  supportUrl: string;
  imprintUrl: string;
  privacyUrl: string;
  defaultLocale: string;
};

export type BrandingAsset = "logo" | "logo-dark" | "favicon";

export type ComponentState = "up" | "down" | "disabled";

export type ComponentStatus = {
  id: string;
  state: ComponentState;
  latencyMs: number;
  error?: string;
  details?: Record<string, number>;
};

export type Host = {
  id: number;
  tenant: string;
  site: string;
  host: string;
  os: string;
  firstSeen: string;
  lastSeen: string;
  online: boolean;
  maintenance: boolean;
};

export type Severity = "info" | "warning" | "critical";

export type Alert = {
  id: number;
  ruleKind: string;
  severity: Severity;
  status: "pending" | "firing" | "resolved";
  tenant: string;
  site: string;
  host: string;
  subject: string;
  value: number | null;
  threshold: number | null;
  /** baseline rules: the usual value at this time */
  baseline?: number | null;
  startedAt: string;
  firingAt: string | null;
  resolvedAt: string | null;
  ackedBy: string | null;
  ackedAt: string | null;
  /** open: covered by an active maintenance window; resolved: was silenced by one */
  maintenance?: boolean;
  /** extra lines, e.g. the latest matching log lines of a log rule */
  details?: string;
  /** "tenant/host" of the failed system this alert follows from (not notified) */
  causedBy?: string;
  /** which channel was notified when (admins only) */
  notifications?: { channelId: number; channel: string; first: string; last: string }[];
  /** alerts of the same incident (same cause) share this id */
  incidentId?: number;
  /** helpdesk tickets of the incident (channel name for admins only) */
  tickets?: IncidentTicket[];
  /** message of the incident for customers and status pages */
  publicMessage?: string;
};

/** A ticket a ticket channel opened for an incident. */
export type IncidentTicket = { incidentId: number; channelId: number; channel: string; number: string; openedAt: string | null; closedAt: string | null };

/** A system in a dependency (id 0/missing = not visible or not in the registry). */
// ---------- topology map ----------
export type TopoStatus = "ok" | "warning" | "critical" | "down" | "maintenance" | "unknown";
export type TopoNode = {
  id: string;
  kind: "system" | "neighbor" | "external";
  tenant?: string;
  name?: string;
  site?: string;
  type?: string;
  hostId?: number;
  status: TopoStatus;
  detail?: string;
  x?: number;
  y?: number;
};
export type TopoEdge = { id: string; from: string; to: string; sources: string[]; fromPort?: string; toPort?: string; label?: string; linkId?: number };
export type TopoSuggestion = { child: string; childHostId: number; parent: string; parentTenant: string; parentHost: string; via: string };
export type TopoWalk = { device: string; tenant: string; collector: string; walkedAt: string | null; error?: string; neighbors: number };
export type Topology = { nodes: TopoNode[]; edges: TopoEdge[]; suggestions: TopoSuggestion[]; walks: TopoWalk[] };

export type SystemRef = { id?: number; tenant: string; host: string; source?: "manual" | "proxmox" | "vsphere" | "collector" };

export type MaintenanceWindow = {
  id: number;
  tenant: string; // "" = everything
  site: string;
  host: string;
  startsAt: string;
  endsAt: string;
  reason: string;
  createdBy: string | null;
  createdAt: string;
  state: "planned" | "active" | "ended";
};

export type MaintenanceInput = {
  tenant: string;
  site: string;
  host: string;
  startsAt?: string;
  endsAt?: string;
  durationMinutes?: number;
  reason: string;
};

export type Rule = {
  kind: string;
  enabled: boolean;
  severity: Severity;
  threshold: number;
  forSeconds: number;
  unit: string;
};

export type ChannelType = "email" | "telegram" | "ntfy" | "webhook" | "ticket";

/** Weekly window: ISO weekdays (1 = Monday) on which it starts, empty = every day; to before from spans midnight. */
export type Schedule = { days: number[]; from: string; to: string };

export type Channel = {
  id: number;
  name: string;
  type: ChannelType;
  config: Record<string, unknown>;
  hasSecret: boolean;
  enabled: boolean;
  minSeverity: Severity;
  tenantId: number | null;
  tenantSlug: string | null;
  locale: string;
  sendResolved: boolean;
  /** only alerts still unacknowledged after that many minutes (0 = immediately) */
  escalateAfterMinutes: number;
  /** on-call hours; null = always */
  schedule: Schedule | null;
  /** daily summary of open alerts */
  digest: boolean;
  lastSuccessAt: string | null;
  lastError: string | null;
  lastErrorAt: string | null;
};

export type ChannelInput = Omit<Channel, "id" | "hasSecret" | "tenantSlug" | "lastSuccessAt" | "lastError" | "lastErrorAt"> & {
  secret: Record<string, string>;
};

export type WatchdogSettings = {
  enabled: boolean;
  channelIds: number[];
  intervalSeconds: number;
  failAfter: number;
  repeatMinutes: number;
  locale: string;
};

export type WatchdogState = {
  settings: WatchdogSettings;
  hasToken: boolean;
  tokenPrefix: string;
  tokenCreatedAt: string | null;
  lastContact: string | null;
  lastContactIp: string;
  state?: "up" | "down";
};

export type NotificationSettings = {
  baseUrl: string;
  repeatMinutes: number;
  /** only alerts this severe are repeated */
  repeatSeverity: Severity;
  /** local time of the daily summary, "HH:MM" */
  digestTime: string;
  timezone: string;
  /** group alerts with the same cause into one incident (one message) */
  incidents: boolean;
  /** grouping window, also the minimum time between two messages about an incident */
  incidentWindowMinutes: number;
};

export type Agent = {
  id: number;
  tenant: string;
  agentId: string;
  name: string;
  kind: "server" | "collector";
  os: string;
  site: string;
  version: string;
  firstSeen: string;
  lastContact: string;
  configStatus: string;
  configError: string | null;
  online: boolean;
  /** services the agent found on its system that are not monitored yet */
  suggestions?: Suggestion[];
  /** the agent ID belongs to one installation (trust on first use); false after "reset binding" */
  bound: boolean;
  /** that installation proves it with its agent key (installed with Ironwatch 0.1.17 or later) */
  hasKey: boolean;
  keyIssuedAt: string | null;
  tokenId: number | null;
};

/** A service on a system (systemd unit or Windows service). */
export type ServiceState = {
  tenant: string;
  host: string;
  os: string;
  name: string;
  displayName?: string;
  state: "running" | "starting" | "failed" | "inactive";
  raw: string;
  startMode?: string;
  ignored?: boolean;
  /** Ignored by Ironwatch itself (boot-order units such as systemd-networkd-wait-online). */
  defaultIgnored?: boolean;
};
export type ServiceSummary = { running: number; starting: number; failed: number; inactive: number; ignored: number };

/** A detected service: monitoring it creates or extends a profile (one click; databases need a connection). */
export type Suggestion = {
  key: string;
  module: string;
  os?: string;
  paths?: string[];
  defaultDsn?: string;
  needsAccess?: boolean;
  needsDsn?: boolean;
};

export type ModuleType = "logfiles" | "iis" | "mssql" | "mysql" | "postgres" | "redis" | "mongodb" | "prometheus" | "apache" | "nginx" | "haproxy" | "traefik" | "caddy" | "diskhealth" | "imagescan" | "adds" | "windns" | "windhcp" | "hyperv";

/** Web server and reverse proxy types (agent modules) shown on the web server tab. */
export type WebServerType = "apache" | "nginx" | "haproxy" | "traefik" | "caddy" | "diskhealth";

export type ProfileModule = {
  key?: string;
  type: ModuleType;
  label?: string;
  paths?: string[];
  /** imagescan: rescan interval of unchanged images in hours (default 24) */
  scanHours?: number;
  hasSecret?: boolean;
  secret?: { dsn: string };
};

export type Profile = {
  id: number;
  name: string;
  tenantId: number | null;
  os: "" | "linux" | "windows";
  site: string;
  hosts: string[];
  enabled: boolean;
  modules: ProfileModule[];
};

export type ProfileInput = Omit<Profile, "id">;

export type Device = {
  id: number;
  tenantId: number;
  tenantSlug: string;
  name: string;
  address: string;
  collector: string;
  site: string;
  modules: string;
  snmpVersion: "2c" | "3";
  hasSecret: boolean;
  enabled: boolean;
};

export type DeviceInput = Omit<Device, "id" | "tenantSlug" | "hasSecret"> & { secret: Record<string, string> };

/** Syslog sender that is not configured as a device, per collector and tenant. */
export type UnknownSender = {
  sourceIp: string;
  host?: string;
  /** "" = central collector */
  collector: string;
  /** lines of a site collector from before the collector label: collector not known */
  collectorUnknown?: boolean;
  /** "" = without tenant */
  tenant: string;
  firstSeen: string;
  lastSeen: string;
  messages: number;
  sample?: string;
};

export type SyslogSettings = {
  centralTenantId: number | null;
  siteCollectors: { collector: string; tenant: string; site?: string }[];
};

export type Check = {
  id: number;
  tenantId: number;
  tenantSlug: string;
  name: string;
  type: "http" | "tcp" | "icmp";
  target: string;
  collector: string;
  enabled: boolean;
};

export type CheckInput = Omit<Check, "id" | "tenantSlug">;

export type VersionInfo = { version: string; commit: string; date: string };

/** customer: read-only customer portal of the user's tenants (always restricted to tenants) */
export type Role = "admin" | "operator" | "viewer" | "customer";

export type User = {
  id: number;
  username: string;
  displayName: string;
  role: Role;
  mustChangePassword: boolean;
  disabled: boolean;
  /** null = all tenants (and the platform itself) */
  tenants: string[] | null;
  createdAt: string;
  lastLoginAt: string | null;
  totpEnabled: boolean;
  totpEnabledAt: string | null;
  /** the 2FA policy applies, but the user has not set it up yet */
  mfaSetupRequired: boolean;
  /** "oidc" = created by single sign-on (no local password) */
  source: "local" | "oidc" | "ldap";
};

export type OIDCMapping = { group: string; role: Role; tenants: string[] | null };
export type OIDCSettings = {
  enabled: boolean;
  displayName: string;
  issuer: string;
  clientId: string;
  secretSet: boolean;
  redirectUrl: string;
  scopes: string;
  usernameClaim: string;
  groupsClaim: string;
  mappings: OIDCMapping[];
};
/** clientSecret: undefined = keep, "" = remove */
export type OIDCInput = Omit<OIDCSettings, "secretSet"> & { clientSecret?: string };
export type LDAPSettings = {
  enabled: boolean;
  url: string;
  startTls: boolean;
  caCert: string;
  bindDn: string;
  passwordSet: boolean;
  baseDn: string;
  userFilter: string;
  usernameAttr: string;
  nameAttr: string;
  groupAttr: string;
  groupBaseDn: string;
  groupFilter: string;
  mappings: OIDCMapping[];
};
/** bindPassword: undefined = keep, "" = remove */
export type LDAPInput = Omit<LDAPSettings, "passwordSet"> & { bindPassword?: string };
export type LDAPTest = {
  connected: boolean;
  passwordChecked?: boolean;
  user?: { dn: string; username: string; displayName: string; groups: string[] };
  access?: boolean;
  role?: Role;
  tenants?: string[] | null;
};
export type OIDCTest = { authorizationEndpoint: string; tokenEndpoint: string; userinfoEndpoint: string; scopesSupported: string[] | null };

export type LoginResult = User | { mfaRequired: true };
export type TOTPStatus = { enabled: boolean; enabledAt: string | null; recoveryCodesLeft: number; required: boolean };
export type TOTPSetup = { secret: string; uri: string; qr: string };
export type MFAPolicy = "none" | "admins" | "all";

export type Tenant = { id: number; slug: string; name: string; createdAt: string; activeTokens: number };

export type AgentToken = {
  id: number;
  tenantId: number;
  tenantSlug: string;
  name: string;
  prefix: string;
  /** "any": created before Ironwatch 0.1.17, valid for servers and site collectors */
  kind: AgentTokenKind | "any";
  /** IDs of the agents that last used this token */
  agents: string[];
  createdBy: string | null;
  createdAt: string;
  lastUsedAt: string | null;
  revokedAt: string | null;
};
export type AgentTokenKind = "server" | "collector";

export type Integrations = { wazuh: { enabled: boolean; dashboardUrl: string }; threatIntel: { enabled: boolean; firmware?: boolean } };

export type AuditEntry = {
  id: number;
  at: string;
  actor: string;
  action: string;
  target: string;
  details: Record<string, unknown>;
  ip: string;
};

// ---------- dashboard views ----------

export type Series = (number | null)[];

export type Stats = { count: number; median: number | null; avg: number | null; max: number | null };

export type HostUsage = { tenant: string; site: string; host: string; cpu: number | null; memory: number | null; disk: number | null };

export type TopEntry = { tenant: string; host: string; mount?: string; value: number };

export type Overview = {
  range: string;
  step: number;
  times: number[];
  counts: {
    systems: number;
    systemsOnline: number;
    devices: number;
    devicesUp: number;
    checks: number;
    checksOk: number;
    alerts: Record<Severity, number>;
    logErrors: number;
    logWarnings: number;
    alertsFired: number;
  };
  now: { cpu: Stats; memory: Stats; disk: Stats };
  series: Record<string, Series | null>;
  top: { cpu: TopEntry[]; memory: TopEntry[]; disk: TopEntry[] };
  forecast: { tenant: string; host: string; mount: string; usedPct: number | null; daysLeft: number }[];
  usage: HostUsage[];
};

export type HostChart = { id: string; unit: "%" | "bps" | "s" | "rps" | "count"; series: { name: string; values: Series }[] };

export type WebTopRow = { value: string; hits: number; bytes?: number };

/** Web server view of a system: status of the web server modules and access statistics from their access logs. */
export type HostWeb = {
  range: string;
  step: number;
  times: number[];
  servers: { type: WebServerType; instance: string; up: boolean; uptimeSeconds: number | null; version?: string; mpm?: string }[];
  /** servers behind the reverse proxies (problems first); HAProxy states also maint, drain, nolb */
  backends: { type: "haproxy" | "traefik" | "caddy"; instance: string; backend?: string; server: string; state: string }[];
  charts: HostChart[];
  access: {
    times: number[];
    step: number;
    requests: Record<string, Series>;
    bytes: Series;
    total: number;
    sentBytes: number;
    clients: number;
    classes: Record<string, number>;
    statuses: WebTopRow[];
    top: Partial<Record<"paths" | "notFound" | "serverErrors" | "clients" | "referers" | "userAgents" | "vhosts", WebTopRow[]>>;
    errors?: Record<string, string>;
  };
};

/** Web server card of the overview: server state and access log figures of the range (null = no web server). */
export type WebSummary = {
  servers: HostWeb["servers"];
  requests: number;
  clients: number;
  errors5xx: number;
  errors4xx: number;
  /** reverse proxies (from their metrics): responses and 5xx in the range, open connections, servers behind them */
  proxy?: { requests: number; errors5xx: number; connections: number | null; servers: number; serversDown: number; backendsDown: string[] };
};

export type RedisRow = {
  instance: string;
  up: boolean;
  version?: string;
  role?: string;
  policy?: string;
  uptimeSeconds: number | null;
  memoryBytes: number | null;
  /** null: no maxmemory limit */
  maxMemoryBytes: number | null;
  clients: number | null;
  keys: number | null;
  evictedPerSec: number | null;
  replicas: number | null;
  persistenceOk: boolean | null;
};

export type HostDetail = {
  webSummary?: WebSummary | null;
  host: Host;
  range: string;
  step: number;
  times: number[];
  facts: { uptimeSeconds?: number; cpuCores?: number; memoryBytes?: number; load1?: number; os?: string; kernel?: string; arch?: string };
  charts: HostChart[];
  disks: { mount: string; sizeBytes: number | null; freeBytes: number | null; usedPct: number | null; daysLeft: number | null }[];
  services: { supported: boolean; total?: number; running?: number; problems?: { name: string; displayName?: string; state: string }[] };
  databases: { type: string; instance: string; up: boolean }[];
  containers: ContainerRow[];
  /** Redis instances (agent module "redis"); values are null while an instance is unreachable */
  redis?: RedisRow[];
  interfaces: { name: string; alias?: string; up: boolean | null; inBps: number | null; outBps: number | null; speedBps: number | null }[];
  alerts: Alert[];
  extension: HostExtension | null;
  /** the system has a web server module (status metrics or access logs) */
  webserver?: boolean;
};

export type CheckStatus = Check & {
  success: boolean | null;
  durationSec: number | null;
  httpStatus: number | null;
  certDays: number | null;
  availability: number | null;
  spark: Series | null;
};

export type DeviceStatus = {
  id: number;
  tenant: string;
  name: string;
  address: string;
  site: string;
  enabled: boolean;
  hostId: number | null;
  up: boolean | null;
  responseSec: number | null;
  inBps: number | null;
  outBps: number | null;
  ifUp: number | null;
  ifTotal: number | null;
  availability: number | null;
  spark: Series | null;
};

export type LogEntry = Record<string, string>;

export type LogClass = "error" | "warning" | "info";

/** Alert rule on log content: at least threshold matches of the search within windowMinutes, per system. */
export type LogRuleInput = {
  name: string;
  filter: { text?: string; tenants?: string[]; hosts?: string[]; sources?: string[]; levels?: LogClass[] };
  threshold: number;
  windowMinutes: number;
  severity: Severity;
  enabled: boolean;
};
export type LogRule = LogRuleInput & { id: number; updatedAt: string };
/** Result of testing a log rule: matches on one system in the last window. */
export type LogMatch = { tenant: string; host: string; count: number; samples: string[] | null; fires: boolean };

/** Log processing: masking personal data and extracting fields, applied by agents before sending. */
export type MaskPreset = "email" | "ipv4" | "ipv6" | "iban" | "secret" | "custom";
export type LogProcSpec = {
  scope: { tenants?: string[]; hosts?: string[]; sources?: string[] };
  action: "mask" | "extract";
  mask?: { preset: MaskPreset; pattern?: string; mode: "redact" | "hash" };
  extract?: { format: "logfmt" | "regex"; pattern?: string; fields?: { name: string; key: string }[] };
};
export type LogProcInput = { name: string; spec: LogProcSpec; enabled: boolean };
export type LogProcRule = LogProcInput & { id: number; updatedAt: string };
export type LogProcSample = { tenant: string; host: string; source: string; time?: string; before: string; after: string; fields: Record<string, string> };

export type LogParams = {
  q?: string;
  tenant?: string[];
  host?: string[];
  source?: string[];
  level?: LogClass[];
  range?: string;
  start?: string;
  end?: string;
};

export type LogSearch = {
  query: string;
  entries: LogEntry[];
  truncated: boolean;
  hits?: { times: number[]; step: number; series: Record<LogClass, Series>; total: number };
};

export type FieldValue = { value: string; hits: number };

export type SavedSearch = { id: number; name: string; params: LogParams; createdAt: string };

// ---------- customer portal and public status pages ----------
/** operational … major_outage: states shown to customers and the public */
export type ObjectState = "operational" | "degraded" | "partial_outage" | "major_outage" | "maintenance" | "unknown";
export type PortalObject = { kind: "system" | "device" | "check"; name: string; site?: string; type?: string; state: ObjectState };
export type PortalIncident = {
  /** 0 = an alert that belongs to no incident */
  id: number;
  tenant: string;
  startedAt: string;
  message: string;
  messageAt: string | null;
  /** ruleKind: host_down, device_down, check_failed, or "other" (no subject: details stay internal) */
  alerts: { ruleKind: string; severity: Severity; host: string; subject: string; startedAt: string }[];
};
export type PortalMaintenance = { tenant: string; site: string; host: string; startsAt: string; endsAt: string; state: "planned" | "active" | "ended" };
export type PortalOverview = {
  tenants: { slug: string; name: string }[];
  objects: PortalObject[];
  incidents: PortalIncident[];
  maintenance: PortalMaintenance[];
  checkedAt: string;
};

export type StatusMember = { kind: "system" | "device" | "check"; name: string };
export type StatusComponent = { name: string; members: StatusMember[] };
export type StatusPage = {
  id: number;
  tenantId: number;
  tenant: string;
  slug: string;
  enabled: boolean;
  title: string;
  description: string;
  components: StatusComponent[];
  historyDays: number;
  hasLogo: boolean;
  createdAt: string;
  updatedAt: string;
};
export type StatusPageInput = Pick<StatusPage, "tenant" | "slug" | "enabled" | "title" | "description" | "components" | "historyDays">;
export type StatusObjects = { systems: { name: string; site?: string }[]; devices: { name: string; site?: string }[]; checks: { name: string }[] };
/** What a public status page shows: public names and states only. */
export type PublicStatus = {
  title: string;
  description: string;
  hasLogo: boolean;
  logoVersion?: number;
  state: ObjectState;
  updatedAt: string;
  historyDays: number;
  components: { name: string; state: ObjectState; uptime: number | null; days: { date: string; availability: number | null }[] }[];
  incidents: { startedAt: string; components: string[]; message: string; messageAt: string | null }[];
  maintenance: { startsAt: string; endsAt: string; state: "active" | "planned"; components: string[] }[];
};

// ---------- availability reports (SLA) ----------
export type ReportPeriod = { period: "last-month" | "this-month" | "custom"; from?: string; to?: string; tenant?: string };
export type ReportObject = {
  kind: "system" | "device" | "check";
  name: string;
  site?: string;
  detail?: string;
  hostId?: number;
  measuredSec: number;
  maintenanceSec: number;
  downtimeSec: number;
  maintenanceDownSec: number;
  incidents: number;
  availability: number | null;
  slaMet: boolean | null;
};
export type ReportIncident = {
  kind: "system" | "device" | "check";
  object: string;
  severity: string;
  start: string;
  end: string | null;
  durationSec: number;
  downtimeSec: number;
  maintenance: boolean;
};
export type ReportMaintenance = { scope: string; reason: string; start: string; end: string; durationSec: number };
export type AvailabilityReport = {
  tenant: string;
  name: string;
  from: string;
  to: string;
  slaTarget: number;
  availability: number | null;
  slaMet: boolean | null;
  summary: { objects: number; missed: number; incidents: number; downtimeSec: number; maintenanceSec: number };
  systems: ReportObject[];
  devices: ReportObject[];
  checks: ReportObject[];
  incidents: ReportIncident[];
  maintenance: ReportMaintenance[];
  days: { date: string; availability: number | null; downtimeSec: number }[];
};
export type ReportResponse = { from: string; to: string; timezone: string; tenants: { slug: string; name: string }[]; reports: AvailabilityReport[] };
export type ReportDelivery = { period: string; status: "sending" | "sent" | "failed"; attempts: number; error: string | null; updatedAt: string };
export type ReportSettings = {
  tenantId: number;
  tenant: string;
  tenantName: string;
  slaTarget: number;
  enabled: boolean;
  channelId: number | null;
  recipients: string[];
  locale: string;
  enabledSince: string | null;
  lastDelivery: ReportDelivery | null;
};
export type ReportSettingsInput = Pick<ReportSettings, "slaTarget" | "enabled" | "channelId" | "recipients" | "locale">;

/** URL of the PDF of a report (downloaded by the browser with the session cookie). */
export const reportPdfURL = (p: ReportPeriod, lang: string) => url(`/api/v1/reports/availability/pdf${query({ ...p, lang })}`);

function query(params: Record<string, string | string[] | number | undefined>) {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === "") continue;
    for (const x of Array.isArray(v) ? v : [v]) q.append(k, String(x));
  }
  const s = q.toString();
  return s ? "?" + s : "";
}

// ---------- extensions ----------

/** Translated text from an extension package: language → text. */
export type Text = Record<string, string>;

export type ExtSetting = {
  key: string;
  type: "text" | "password" | "number" | "bool" | "select";
  label: Text;
  help?: Text;
  default?: string;
  required?: boolean;
  options?: string[];
  /** Shown only while other settings have one of the values ("a|b"). */
  showIf?: Record<string, string>;
};

/** Whether a package setting applies with the values entered so far (see showIf). */
export function settingVisible(s: ExtSetting, values: Record<string, string>, all: ExtSetting[]): boolean {
  return Object.entries(s.showIf ?? {}).every(([k, want]) => {
    const v = values[k] || all.find((x) => x.key === k)?.default || "";
    return want.split("|").includes(v);
  });
}

export type Extension = {
  id: string;
  version: string;
  source: string;
  enabled: boolean;
  installedAt: string;
  updatedAt: string;
  error?: string;
  name: Text;
  description?: Text;
  author?: string;
  license?: string;
  homepage?: string;
  category?: string;
  icon?: string;
  class?: "network" | "service";
  settings: ExtSetting[];
  alerts: { kind: string; name: Text }[];
  dashboards: { id: string; title: Text }[];
  intervalSeconds?: number;
  instances: number;
  snmp?: boolean;
  nut?: boolean;
  modbus?: boolean;
  bacnet?: boolean;
  mqtt?: boolean;
  syslogRules?: number;
  network: ExtNetwork;
  /** How the catalog was checked when the package was installed from it (missing = uploaded). */
  signature?: SignatureStatus;
  /** Name of the trusted publisher key that signed the catalog. */
  publisher?: string;
  /** The catalog offers this newer version. */
  availableVersion?: string;
};

export type SignatureStatus = "builtin" | "verified" | "unsigned" | "invalid";

/** Result of checking the publisher signature of the catalog. */
export type CatalogSignature = { status: SignatureStatus; publisher?: string; error?: string; blocked: boolean };

export type TrustedKey = { name: string; publicKey: string };

/** Hosts a package contacts and its TLS handling (shown before installing). */
export type ExtNetwork = {
  /** Requests go to the address entered for each instance. */
  instanceAddress: boolean;
  /** Fixed hosts, hosts built from other settings and defaults of the address settings. */
  hosts: string[];
  insecureTls: "never" | "optional" | "always";
  snmp?: boolean;
  /** Some requests use the Network UPS Tools protocol (TCP 3493). */
  nut?: boolean;
  /** Some requests read Modbus TCP registers (TCP 502, read-only). */
  modbus?: boolean;
  /** Some requests read BACnet/IP objects (UDP 47808, read-only). */
  bacnet?: boolean;
  /** Some requests subscribe to topics of an MQTT broker (never publish). */
  mqtt?: boolean;
};

/** A package as it would be installed (preview before installing). */
export type ExtPreview = Extension & { sha256: string; previousVersion?: string };

export type ExtensionSettings = {
  catalogUrl: string;
  browseUrl: string;
  allowedTargets: string[];
  trustedKeys: TrustedKey[];
  requireSignature: boolean;
};

export type CatalogEntry = { id: string; name: Text; description?: Text; version: string; category?: string; file: string };

export type ExtInstance = {
  id: number;
  extensionId: string;
  tenantId: number;
  tenantSlug: string;
  name: string;
  site: string;
  collector: string;
  settings: Record<string, string>;
  hasSecret: boolean;
  enabled: boolean;
  lastRunAt: string | null;
  lastUp: boolean | null;
  lastError: string | null;
};

export type ExtInstanceInput = {
  id?: number;
  extensionId: string;
  tenantId: number;
  name: string;
  site: string;
  collector: string;
  settings: Record<string, string>;
  enabled: boolean;
};

export type ExtTestResult = {
  up: boolean;
  durationMs: number;
  requests: { id: string; status?: number; error?: string; warning?: string; optional?: boolean; samples: number; details?: string[] }[];
  samples: { name: string; labels?: Record<string, string>; value: number }[];
};

export type ExtensionViews = {
  extensions: { id: string; name: Text; icon?: string; dashboards: { id: string; title: Text }[] }[];
  ruleNames: Record<string, Text>;
};

export type DashboardPanel = {
  title: Text;
  type: "chart" | "stat" | "table";
  unit?: string;
  width: number;
  series?: { name: Text; values: Series }[];
  value?: number;
  columns?: { label: Text; field: string; map?: Text }[];
  rows?: Record<string, string>[];
  error?: string;
};

export type { PanelDef, GuidedPanel, MetricRef } from "./dashEdit";

/** A dashboard a user built (panels only in the detail view). */
export type CustomDashboard = {
  id: number;
  ownerId: number | null;
  ownerName: string;
  title: string;
  tenant: string;
  shared: boolean;
  panels: PanelDef[] | null;
  createdAt: string;
  updatedAt: string;
  canEdit: boolean;
  own: boolean;
  /** queries and chosen systems are not shown to this user (they may name other tenants' systems) */
  configHidden: boolean;
};
export type DashboardInput = { title: string; tenant: string; shared: boolean; panels: PanelDef[] };
export type DashboardMeta = { metrics: MetricRef[]; tenants: { slug: string; name: string }[]; allTenants: boolean };
export type DashboardData = { id: number; title: string; range: string; step: number; times: number[]; panels: DashboardPanel[] };

export type ExtDashboard = { id: string; title: Text; extension: string; range: string; step: number; times: number[]; panels: DashboardPanel[] };

export type HostExtension = {
  id: string;
  name: Text;
  instanceId: number;
  lastRunAt: string | null;
  lastUp: boolean | null;
  lastError: string | null;
  facts: { label: Text; value: string | number; unit?: string }[];
  charts: { id: string; title: Text; unit: string; series: { name: Text; values: Series }[] }[];
};

/** Picks the text for the UI language (fallback English, then any). */
export function tr(text: Text | undefined, lang: string | undefined): string {
  if (!text) return "";
  return text[lang ?? "en"] || text.en || Object.values(text)[0] || "";
}

/** SNMP read credentials tried by network discovery (never returned by the API). */
export type DiscoverySNMP = {
  version: string;
  community?: string;
  user?: string;
  authProtocol?: string;
  authPassword?: string;
  privProtocol?: string;
  privPassword?: string;
  context?: string;
};

/** Network discovery configuration of a site collector. */
export type DiscoverySite = {
  id: number;
  tenant: string;
  collector: string;
  enabled: boolean;
  subnets: string[];
  exclude: string[];
  ports: number[];
  rate: number;
  intervalHours: number;
  hasSnmp: boolean;
  snmpCount: number;
  alertUnknown: boolean;
  runStartedAt: string | null;
  runRequested: boolean;
  /** claimed, no report yet */
  running: boolean;
  /** claimed hours ago without a report: lost (it is handed out again) */
  runLost: boolean;
  lastRunAt: string | null;
  lastCompleteAt: string | null;
  lastScanned: number;
  lastFound: number;
  lastError: string;
};

export type DiscoverySiteInput = {
  tenant?: string;
  collector?: string;
  enabled: boolean;
  subnets: string[];
  exclude: string[];
  ports: number[];
  rate: number;
  intervalHours: number;
  alertUnknown: boolean;
  /** replaces the stored credentials; omitted = keep them, [] = remove them */
  snmp?: DiscoverySNMP[];
};

export type DiscoveryCollector = { tenant: string; collector: string; site: string; version: string };

/** A device found by network discovery. */
export type DiscoveredDevice = {
  id: number;
  site: number;
  tenant: string;
  collector: string;
  /** MAC address, or "ip:" and the address (no or a randomised MAC address) */
  ident: string;
  ip: string;
  mac: string;
  /** locally administered (randomised) MAC address: the device is identified by its address */
  randomMac: boolean;
  vendor: string;
  hostname: string;
  ports: number[];
  snmpName: string;
  snmpDescr: string;
  snmpObjectId: string;
  firstSeen: string;
  lastSeen: string;
  status: "new" | "ignored" | "known";
  statusBy: string;
  statusAt: string | null;
  inLastRun: boolean;
  /** guessed device type ("" = unknown) */
  type: string;
  /** catalog packages that fit; port = where its web interface or API answered */
  packages: { id: string; port?: number }[];
  monitored: boolean;
};

/** Error returned by the API: `code` is stable and translated via `errors.<code>`. */
export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    public field?: string,
    message?: string,
  ) {
    super(message || code);
  }
}

/** Fired when any request returns 401, so the app can show the login page. */
export const UNAUTHENTICATED_EVENT = "ironwatch:unauthenticated";

async function request<T>(method: string, path: string, body?: unknown, raw?: Blob): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (method !== "GET") headers["X-Requested-With"] = "ironwatch"; // CSRF guard expected by the API
  let payload: BodyInit | undefined;
  if (raw) {
    payload = raw;
    headers["Content-Type"] = raw.type || "application/octet-stream";
  } else if (body !== undefined) {
    payload = JSON.stringify(body);
    headers["Content-Type"] = "application/json";
  }
  const res = await fetch(url(path), { method, headers, body: payload, credentials: "same-origin" });
  if (res.status === 204) return undefined as T;
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (res.status === 401 && !path.startsWith("/api/v1/auth/login")) window.dispatchEvent(new Event(UNAUTHENTICATED_EVENT));
    throw new ApiError(res.status, data.error ?? "http_" + res.status, data.field, data.message);
  }
  return data as T;
}

const get = <T>(p: string) => request<T>("GET", p);

export const api = {
  securityOverview: (range: string) => get<SecurityOverview>(`/api/v1/security/overview${query({ range })}`),
  securityEvents: (p: { range: string; host?: string; minLevel?: string; q?: string; limit?: string }) =>
    get<{ events: SecEvent[]; total: number }>(`/api/v1/security/events${query(p)}`),
  securityVulns: (p: { tenant?: string; host?: string; severity?: string; q?: string; exploited?: string; sort?: string }) =>
    get<{ vulnerabilities: SecVuln[]; total: number; intel?: ThreatIntelStatus }>(`/api/v1/security/vulnerabilities${query(p)}`),
  hostSecurity: (id: number) => get<HostSecurity>(`/api/v1/hosts/${id}/security`),
  images: () => get<{ hosts: ImageHost[]; images: ContainerImage[] }>("/api/v1/security/images"),
  imageVulns: (p: { tenant?: string; host?: string; severity?: string; q?: string; exploited?: string; running?: string; sort?: string }) =>
    get<{ vulnerabilities: ImageVuln[]; total: number; intel?: ThreatIntelStatus }>(`/api/v1/security/images/vulnerabilities${query(p)}`),
  firmware: () => get<{ items: InventoryItem[]; status: FirmwareMatching; intel?: ThreatIntelStatus }>("/api/v1/security/firmware"),
  firmwareVulns: (p: { tenant?: string; host?: string; vendor?: string; severity?: string; q?: string; exploited?: string; sort?: string }) =>
    get<{ vulnerabilities: FirmwareVuln[]; total: number; intel?: ThreatIntelStatus; status: FirmwareMatching }>(`/api/v1/security/firmware/vulnerabilities${query(p)}`),
  hostFirmware: (id: number) =>
    get<{ items: InventoryItem[]; history: FirmwareChange[]; vulnerabilities: FirmwareVuln[]; status: FirmwareMatching }>(`/api/v1/hosts/${id}/firmware`),
  networkVulns: (p: { tenant?: string; kind?: string; system?: string; severity?: string; q?: string; exploited?: string; match?: string; sort?: string; limit?: string }) =>
    get<{
      vulnerabilities: NetworkVuln[];
      total: number;
      intel?: ThreatIntelStatus;
      connections: NetworkScanStatus[];
      counts: { matched: Partial<Record<VulnSeverity, number>>; unmatched: Partial<Record<VulnSeverity, number>> };
    }>(`/api/v1/security/network${query(p)}`),
  hostImages: (id: number) => get<{ status: Omit<ImageHost, "images" | "hostId"> | null; images: ContainerImage[] }>(`/api/v1/hosts/${id}/images`),
  securityScore: (tenant?: string) => get<SecurityScore>(`/api/v1/security/score${query({ tenant })}`),
  securityScoreHistory: (tenant: string, host?: string, days = 90) =>
    get<{ snapshots: ScoreSnapshot[] }>(`/api/v1/security/score/history${query({ tenant, host, days: String(days) })}`),
  securityCompliance: (tenant?: string) => get<Compliance>(`/api/v1/security/compliance${query({ tenant })}`),
  securityLifecycle: (host?: string) =>
    get<{ items: LifecycleItem[]; summary: { eol: number; soon: number } | null; intel?: ThreatIntelStatus }>(`/api/v1/security/lifecycle${query({ host })}`),
  branding: () => get<Branding>("/api/v1/branding"),
  version: () => get<VersionInfo>("/api/v1/version"),
  status: () => get<{ checkedAt: string; components: ComponentStatus[] }>("/api/v1/status"),
  hosts: () => get<{ hosts: Host[] }>("/api/v1/hosts"),
  overview: (range: string) => get<Overview>(`/api/v1/overview${query({ range })}`),
  hostDetail: (id: number, range: string) => get<HostDetail>(`/api/v1/hosts/${id}/detail${query({ range })}`),
  hostWeb: (id: number, range: string) => get<HostWeb>(`/api/v1/hosts/${id}/web${query({ range })}`),
  checksStatus: (range: string) => get<{ range: string; step: number; times: number[]; checks: CheckStatus[]; devices: DeviceStatus[] }>(
    `/api/v1/checks/status${query({ range })}`,
  ),
  searchLogs: (p: LogParams & { limit?: number; hits?: boolean }) =>
    get<LogSearch>(`/api/v1/logs/search${query({ ...p, hits: p.hits === false ? "0" : undefined })}`),
  logFacets: (p: LogParams) => get<{ facets: Record<string, FieldValue[]> }>(`/api/v1/logs/facets${query(p)}`),
  logContext: (streamId: string, time: string) =>
    get<{ before: LogEntry[]; after: LogEntry[] }>(`/api/v1/logs/context${query({ stream_id: streamId, time })}`),
  unknownSenders: (range: string) => get<{ senders: UnknownSender[]; truncated: boolean }>(`/api/v1/logs/unknown-senders${query({ range })}`),
  syslogSettings: () => get<SyslogSettings>("/api/v1/settings/syslog"),
  putSyslogSettings: (tenantId: number | null) => request<void>("PUT", "/api/v1/settings/syslog", { collector: "", tenantId }),
  savedSearches: () => get<{ searches: SavedSearch[] }>("/api/v1/logs/saved"),
  saveSearch: (name: string, params: LogParams) => request<SavedSearch>("POST", "/api/v1/logs/saved", { name, params }),
  deleteSavedSearch: (id: number) => request<void>("DELETE", `/api/v1/logs/saved/${id}`),
  deleteHost: (id: number) => request<void>("DELETE", `/api/v1/hosts/${id}`),
  hostDependency: (id: number) => get<{ parent: SystemRef | null; dependents: SystemRef[] }>(`/api/v1/hosts/${id}/dependency`),
  setHostParent: (id: number, parent: { tenant: string; host: string }) => request<void>("PUT", `/api/v1/hosts/${id}/parent`, parent),
  topology: () => get<Topology>("/api/v1/topology"),
  saveTopologyPositions: (body: { pin?: { node: string; x: number; y: number }[]; unpin?: string[] }) =>
    request<void>("PUT", "/api/v1/topology/positions", body),
  createTopologyLink: (body: { a: { tenant: string; host: string }; b: { tenant: string; host: string }; label: string }) =>
    request<{ id: number }>("POST", "/api/v1/topology/links", body),
  deleteTopologyLink: (id: number) => request<void>("DELETE", `/api/v1/topology/links/${id}`),
  dismissTopologySuggestion: (child: string, parent: string) => request<void>("POST", "/api/v1/topology/suggestions/dismiss", { child, parent }),

  agents: () => get<{ agents: Agent[] }>("/api/v1/agents"),
  deleteAgent: (id: number) => request<void>("DELETE", `/api/v1/agents/${id}`),
  resetAgentBinding: (id: number) => request<void>("POST", `/api/v1/agents/${id}/reset-binding`),
  agentKeySettings: () => get<{ requireKey: boolean }>("/api/v1/settings/agent-keys"),
  putAgentKeySettings: (requireKey: boolean) => request<{ requireKey: boolean }>("PUT", "/api/v1/settings/agent-keys", { requireKey }),
  services: (hostId?: number) =>
    get<{ services: ServiceState[]; summary: ServiceSummary }>("/api/v1/services" + (hostId === undefined ? "" : `?hostId=${hostId}`)),
  setServiceIgnored: (r: { tenant: string; host: string; service: string; ignored: boolean }) => request<void>("PUT", "/api/v1/services/ignore", r),
  monitorService: (id: number, service: string, dsn?: string) =>
    request<{ profile: string; suggestions: Suggestion[] }>("POST", `/api/v1/agents/${id}/monitor`, { service, dsn }),
  profiles: () => get<{ profiles: Profile[]; moduleTypes: ModuleType[] }>("/api/v1/agent-profiles"),
  saveProfile: (id: number | undefined, p: ProfileInput) =>
    request<Profile>(id ? "PUT" : "POST", id ? `/api/v1/agent-profiles/${id}` : "/api/v1/agent-profiles", p),
  deleteProfile: (id: number) => request<void>("DELETE", `/api/v1/agent-profiles/${id}`),
  devices: () => get<{ devices: Device[] }>("/api/v1/devices"),
  saveDevice: (id: number | undefined, d: DeviceInput) =>
    request<Device>(id ? "PUT" : "POST", id ? `/api/v1/devices/${id}` : "/api/v1/devices", d),
  deleteDevice: (id: number) => request<void>("DELETE", `/api/v1/devices/${id}`),
  checks: () => get<{ checks: Check[] }>("/api/v1/checks"),
  saveCheck: (id: number | undefined, c: CheckInput) =>
    request<{ id: number }>(id ? "PUT" : "POST", id ? `/api/v1/checks/${id}` : "/api/v1/checks", c),
  deleteCheck: (id: number) => request<void>("DELETE", `/api/v1/checks/${id}`),

  extensions: () => get<{ extensions: Extension[]; settings: ExtensionSettings; formatVersion: number }>("/api/v1/extensions"),
  installExtension: (file: Blob) => request<Extension>("POST", "/api/v1/extensions", undefined, file),
  previewExtension: (file: Blob) => request<ExtPreview>("POST", "/api/v1/extensions/preview", undefined, file),
  setExtensionEnabled: (id: string, enabled: boolean) => request<void>("PATCH", `/api/v1/extensions/${id}`, { enabled }),
  deleteExtension: (id: string) => request<void>("DELETE", `/api/v1/extensions/${id}`),
  extensionCatalog: () =>
    get<{
      settings: ExtensionSettings;
      extensions: CatalogEntry[];
      error?: string;
      signature?: CatalogSignature;
      updates?: Record<string, string>;
    }>("/api/v1/extension-catalog"),
  installFromCatalog: (id: string, sha256?: string) =>
    request<Extension>("POST", `/api/v1/extension-catalog/${id}/install${query({ sha256 })}`),
  previewFromCatalog: (id: string) => request<ExtPreview>("POST", `/api/v1/extension-catalog/${id}/preview`),
  saveExtensionSettings: (s: ExtensionSettings) => request<ExtensionSettings>("PUT", "/api/v1/settings/extensions", s),
  extInstances: () => get<{ instances: ExtInstance[] }>("/api/v1/extension-instances"),
  saveExtInstance: (id: number | undefined, i: ExtInstanceInput) =>
    request<{ id: number }>(id ? "PUT" : "POST", id ? `/api/v1/extension-instances/${id}` : "/api/v1/extension-instances", i),
  deleteExtInstance: (id: number) => request<void>("DELETE", `/api/v1/extension-instances/${id}`),
  testExtInstance: (i: ExtInstanceInput) => request<ExtTestResult>("POST", "/api/v1/extension-instances/test", i),
  extensionViews: () => get<ExtensionViews>("/api/v1/extensions/views"),
  discoverySites: () =>
    get<{ sites: DiscoverySite[]; collectors: DiscoveryCollector[]; defaults: { ports: number[]; rate: number; intervalHours: number } }>(
      "/api/v1/discovery/sites",
    ),
  saveDiscoverySite: (id: number | undefined, s: DiscoverySiteInput) =>
    request<{ id: number }>(id ? "PUT" : "POST", id ? `/api/v1/discovery/sites/${id}` : "/api/v1/discovery/sites", s),
  deleteDiscoverySite: (id: number) => request<void>("DELETE", `/api/v1/discovery/sites/${id}`),
  runDiscoverySite: (id: number) => request<void>("POST", `/api/v1/discovery/sites/${id}/run`),
  acknowledgeDiscoverySite: (id: number) => request<{ devices: number }>("POST", `/api/v1/discovery/sites/${id}/acknowledge`),
  discoveredDevices: (site?: number) => get<{ devices: DiscoveredDevice[] }>(`/api/v1/discovery/devices${query({ site: site ? String(site) : undefined })}`),
  setDiscoveredStatus: (id: number, status: DiscoveredDevice["status"]) => request<void>("PUT", `/api/v1/discovery/devices/${id}`, { status }),
  greenboneConnections: () =>
    get<{ connections: GreenboneConnection[]; collectors: DiscoveryCollector[]; defaults: { port: number; minQod: number; intervalMinutes: number } }>(
      "/api/v1/greenbone/connections",
    ),
  saveGreenbone: (id: number | undefined, g: GreenboneInput) =>
    request<{ id: number }>(id ? "PUT" : "POST", id ? `/api/v1/greenbone/connections/${id}` : "/api/v1/greenbone/connections", g),
  deleteGreenbone: (id: number) => request<void>("DELETE", `/api/v1/greenbone/connections/${id}`),
  runGreenbone: (id: number) => request<void>("POST", `/api/v1/greenbone/connections/${id}/run`),
  dashboards: () => get<{ dashboards: CustomDashboard[]; canCreate: boolean }>("/api/v1/dashboards"),
  dashboardMeta: () => get<DashboardMeta>("/api/v1/dashboards/meta"),
  dashboard: (id: number) => get<CustomDashboard>(`/api/v1/dashboards/${id}`),
  saveDashboard: (id: number | undefined, d: DashboardInput) =>
    request<CustomDashboard>(id ? "PUT" : "POST", id ? `/api/v1/dashboards/${id}` : "/api/v1/dashboards", d),
  deleteDashboard: (id: number) => request<void>("DELETE", `/api/v1/dashboards/${id}`),
  dashboardData: (id: number, range: string) => get<DashboardData>(`/api/v1/dashboards/${id}/data${query({ range })}`),
  previewDashboard: (d: DashboardInput, range: string) => request<DashboardData>("POST", `/api/v1/dashboards/preview${query({ range })}`, d),
  importDashboard: (file: Blob) =>
    request<{ dashboards: { id: number; title: string }[]; deviceIgnored: boolean }>("POST", "/api/v1/dashboards/import", undefined, file),
  extDashboard: (ext: string, dash: string, range: string) => get<ExtDashboard>(`/api/v1/extensions/${ext}/dashboards/${dash}${query({ range })}`),

  alerts: () => get<{ open: Alert[]; resolved: Alert[] }>("/api/v1/alerts"),
  ackAlert: (id: number) => request<Alert>("POST", `/api/v1/alerts/${id}/ack`),
  ackIncident: (id: number) => request<{ acknowledged: number }>("POST", `/api/v1/incidents/${id}/ack`),
  setIncidentMessage: (id: number, message: string) => request<unknown>("PUT", `/api/v1/incidents/${id}/public-message`, { message }),
  portal: () => get<PortalOverview>("/api/v1/portal/overview"),
  statusPages: () => get<{ pages: StatusPage[] }>("/api/v1/status-pages"),
  statusObjects: (tenant: string) => get<StatusObjects>(`/api/v1/status-pages/objects${query({ tenant })}`),
  createStatusPage: (p: StatusPageInput) => request<StatusPage>("POST", "/api/v1/status-pages", p),
  updateStatusPage: (id: number, p: StatusPageInput) => request<StatusPage>("PUT", `/api/v1/status-pages/${id}`, p),
  deleteStatusPage: (id: number) => request<void>("DELETE", `/api/v1/status-pages/${id}`),
  rotateStatusSlug: (id: number) => request<StatusPage>("POST", `/api/v1/status-pages/${id}/rotate-slug`),
  previewStatusPage: (id: number) => get<PublicStatus>(`/api/v1/status-pages/${id}/preview`),
  putStatusLogo: (id: number, file: Blob) => request<StatusPage>("PUT", `/api/v1/status-pages/${id}/logo`, undefined, file),
  deleteStatusLogo: (id: number) => request<StatusPage>("DELETE", `/api/v1/status-pages/${id}/logo`),
  publicStatus: (slug: string) => get<PublicStatus>(`/api/v1/public/status/${encodeURIComponent(slug)}`),
  maintenance: () => get<{ windows: MaintenanceWindow[] }>("/api/v1/maintenance"),
  createMaintenance: (m: MaintenanceInput) => request<MaintenanceWindow>("POST", "/api/v1/maintenance", m),
  deleteMaintenance: (id: number) => request<void>("DELETE", `/api/v1/maintenance/${id}`),
  rules: () => get<{ rules: Rule[] }>("/api/v1/alert-rules"),
  logRules: () => get<{ rules: LogRule[] }>("/api/v1/log-rules"),
  createLogRule: (r: LogRuleInput) => request<LogRule>("POST", "/api/v1/log-rules", r),
  updateLogRule: (id: number, r: LogRuleInput) => request<LogRule>("PUT", `/api/v1/log-rules/${id}`, r),
  deleteLogRule: (id: number) => request<void>("DELETE", `/api/v1/log-rules/${id}`),
  testLogRule: (r: LogRuleInput) => request<{ query: string; matches: LogMatch[] }>("POST", "/api/v1/log-rules/test", r),
  logProcessing: () => get<{ rules: LogProcRule[]; sources: string[] }>("/api/v1/log-processing"),
  createLogProcessing: (r: LogProcInput) => request<LogProcRule>("POST", "/api/v1/log-processing", r),
  updateLogProcessing: (id: number, r: LogProcInput) => request<LogProcRule>("PUT", `/api/v1/log-processing/${id}`, r),
  deleteLogProcessing: (id: number) => request<void>("DELETE", `/api/v1/log-processing/${id}`),
  testLogProcessing: (r: LogProcInput & { lines: string[] }) =>
    request<{ fromLogs: boolean; samples: LogProcSample[] }>("POST", "/api/v1/log-processing/test", r),
  updateRule: (r: Rule) =>
    request<Rule>("PUT", `/api/v1/alert-rules/${r.kind}`, {
      enabled: r.enabled,
      severity: r.severity,
      threshold: r.threshold,
      forSeconds: r.forSeconds,
    }),

  channels: () => get<{ channels: Channel[] }>("/api/v1/notification-channels"),
  createChannel: (c: ChannelInput) => request<Channel>("POST", "/api/v1/notification-channels", c),
  updateChannel: (id: number, c: ChannelInput) => request<Channel>("PUT", `/api/v1/notification-channels/${id}`, c),
  deleteChannel: (id: number) => request<void>("DELETE", `/api/v1/notification-channels/${id}`),
  testChannel: (id: number) => request<{ ok: boolean }>("POST", `/api/v1/notification-channels/${id}/test`),
  notificationSettings: () =>
    get<{ settings: NotificationSettings; bundledNtfy: boolean; ntfyTopicHint: string; ntfyPublicUrl: string; ntfyPort: string }>(
      "/api/v1/settings/notifications",
    ),
  saveNotificationSettings: (s: NotificationSettings) =>
    request<{ settings: NotificationSettings }>("PUT", "/api/v1/settings/notifications", s),
  ntfyApp: () => request<{ username: string; password: string; topicPrefix: string }>("POST", "/api/v1/settings/notifications/ntfy-app"),

  me: () => get<User>("/api/v1/auth/me"),
  login: (username: string, password: string) => request<LoginResult>("POST", "/api/v1/auth/login", { username, password }),
  loginMfa: (p: { code: string } | { recoveryCode: string }) => request<User>("POST", "/api/v1/auth/login/mfa", p),
  totp: () => get<TOTPStatus>("/api/v1/auth/totp"),
  totpSetup: (currentPassword: string) => request<TOTPSetup>("POST", "/api/v1/auth/totp/setup", { currentPassword }),
  totpEnable: (code: string) => request<{ user: User; recoveryCodes: string[] }>("POST", "/api/v1/auth/totp/enable", { code }),
  totpDisable: (currentPassword: string, code: string) => request<User>("POST", "/api/v1/auth/totp/disable", { currentPassword, code }),
  totpRecoveryCodes: (currentPassword: string, code: string) =>
    request<{ recoveryCodes: string[] }>("POST", "/api/v1/auth/totp/recovery-codes", { currentPassword, code }),
  resetUserTotp: (id: number) => request<void>("DELETE", `/api/v1/users/${id}/totp`),
  oidcPublic: () => get<{ enabled: boolean; displayName: string }>("/api/v1/auth/oidc"),
  oidcSettings: () => get<OIDCSettings>("/api/v1/settings/oidc"),
  saveOidcSettings: (o: OIDCInput) => request<OIDCSettings>("PUT", "/api/v1/settings/oidc", o),
  testOidc: (issuer: string) => request<OIDCTest>("POST", "/api/v1/settings/oidc/test", { issuer }),
  ldapSettings: () => get<LDAPSettings>("/api/v1/settings/ldap"),
  saveLdapSettings: (l: LDAPInput) => request<LDAPSettings>("PUT", "/api/v1/settings/ldap", l),
  testLdap: (l: LDAPInput & { testUsername?: string; testPassword?: string }) => request<LDAPTest>("POST", "/api/v1/settings/ldap/test", l),
  security: () => get<{ requireMfa: MFAPolicy }>("/api/v1/settings/security"),
  saveSecurity: (requireMfa: MFAPolicy) => request<{ requireMfa: MFAPolicy }>("PUT", "/api/v1/settings/security", { requireMfa }),
  logout: () => request<void>("POST", "/api/v1/auth/logout"),
  changePassword: (currentPassword: string, newPassword: string) =>
    request<User>("POST", "/api/v1/auth/password", { currentPassword, newPassword }),

  users: () => get<{ users: User[] }>("/api/v1/users"),
  createUser: (u: { username: string; displayName: string; role: Role; tenants?: string[] | null }) =>
    request<{ user: User; temporaryPassword: string }>("POST", "/api/v1/users", u),
  updateUser: (id: number, p: Partial<Pick<User, "displayName" | "role" | "disabled" | "tenants">>) =>
    request<User>("PATCH", `/api/v1/users/${id}`, p),
  resetPassword: (id: number) => request<{ temporaryPassword: string }>("POST", `/api/v1/users/${id}/reset-password`),
  deleteUser: (id: number) => request<void>("DELETE", `/api/v1/users/${id}`),

  availabilityReport: (p: ReportPeriod) => get<ReportResponse>(`/api/v1/reports/availability${query(p)}`),
  reportSettings: () => get<{ settings: ReportSettings[]; defaultSlaTarget: number }>("/api/v1/report-settings"),
  saveReportSettings: (tenantId: number, s: ReportSettingsInput) => request<ReportSettings>("PUT", `/api/v1/report-settings/${tenantId}`, s),
  sendReport: (tenantId: number) => request<{ period: string; recipients: number }>("POST", `/api/v1/report-settings/${tenantId}/send`),
  tenants: () => get<{ tenants: Tenant[] }>("/api/v1/tenants"),
  createTenant: (slug: string, name: string) => request<Tenant>("POST", "/api/v1/tenants", { slug, name }),
  deleteTenant: (id: number) => request<void>("DELETE", `/api/v1/tenants/${id}`),
  agentTokens: () => get<{ tokens: AgentToken[] }>("/api/v1/agent-tokens"),
  createAgentToken: (tenantId: number, name: string, kind: AgentTokenKind) =>
    request<{ id: number; token: string; prefix: string }>("POST", "/api/v1/agent-tokens", { tenantId, name, kind }),
  revokeAgentToken: (id: number) => request<void>("DELETE", `/api/v1/agent-tokens/${id}`),

  brandingSettings: () =>
    get<{ settings: BrandingSettings; assets: Record<BrandingAsset, boolean>; defaults: Branding }>("/api/v1/settings/branding"),
  saveBranding: (s: BrandingSettings) => request<Branding>("PUT", "/api/v1/settings/branding", s),
  uploadBrandingAsset: (name: BrandingAsset, file: Blob) =>
    request<Branding>("PUT", `/api/v1/settings/branding/${name}`, undefined, file),
  deleteBrandingAsset: (name: BrandingAsset) => request<Branding>("DELETE", `/api/v1/settings/branding/${name}`),

  watchdog: () => get<WatchdogState>("/api/v1/settings/watchdog"),
  saveWatchdog: (s: WatchdogSettings) => request<WatchdogState>("PUT", "/api/v1/settings/watchdog", s),
  watchdogToken: () => request<{ token: string; prefix: string }>("POST", "/api/v1/settings/watchdog/token"),
  integrations: () =>
    get<{ settings: Integrations; wazuhCredentialsKnown: boolean; wazuhEnrollmentPasswordKnown?: boolean; threatIntel?: ThreatIntelStatus; firmware?: FirmwareMatching }>(
      "/api/v1/settings/integrations",
    ),
  saveIntegrations: (s: Integrations) =>
    request<{ settings: Integrations; wazuhCredentialsKnown: boolean; threatIntel?: ThreatIntelStatus; firmware?: FirmwareMatching }>("PUT", "/api/v1/settings/integrations", s),
  wazuhCredentials: () => request<{ username: string; password: string }>("POST", "/api/v1/settings/integrations/wazuh/credentials"),
  /** Wazuh agent enrollment password for the install commands (audited) */
  wazuhEnrollmentPassword: () => request<{ password: string }>("POST", "/api/v1/settings/integrations/wazuh/enrollment-password"),

  audit: () => get<{ entries: AuditEntry[] }>("/api/v1/audit"),
};
