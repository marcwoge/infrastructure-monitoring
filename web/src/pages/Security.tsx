// SPDX-License-Identifier: AGPL-3.0-only
// Security module (Wazuh): events, systems and vulnerabilities, filtered to the user's tenants by the API.
import { useCallback, useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, ApiError, imageSbomURL, type ContainerImage, type ImageHost, type NetworkVuln, type Lifecycle, type LifecycleItem, type DebianFix, type Remedy, type SecEvent, type SecLevel, type ThreatIntelInfo, type VulnSeverity } from "../api";
import { Chart } from "../components/Chart";
import { Empty, RangePicker, RANGES, Tile, useStoredState, type Range } from "../components/widgets";
import { formatDateTime, useErrorText } from "../ui";
import { usePoll } from "../usePoll";
import { DeviceFirmwareCard } from "./Firmware";

const LEVEL_COLORS: Record<SecLevel, string> = { critical: "#991b1b", high: "#dc2626", medium: "#d97706", low: "#64748b" };
const LEVELS: SecLevel[] = ["critical", "high", "medium", "low"];
const VULN_SEVERITIES: VulnSeverity[] = ["critical", "high", "medium", "low", "pending"];

export function LevelBadge({ level, severity }: { level: number; severity: SecLevel }) {
  const { t } = useTranslation();
  const cls = severity === "critical" || severity === "high" ? "badge-down" : severity === "medium" ? "badge-warn" : "badge-info";
  return (
    <span className={`badge ${cls}`} title={t(`security.level.${severity}`)}>
      {level}
    </span>
  );
}

export function VulnBadge({ severity }: { severity: VulnSeverity }) {
  const { t } = useTranslation();
  const cls = severity === "critical" || severity === "high" ? "badge-down" : severity === "medium" ? "badge-warn" : "badge-info";
  return <span className={`badge ${cls}`}>{t(`security.vuln.${severity}`)}</span>;
}

/** EPSS probability as percent ("<0.1 %" for tiny values). */
export function formatEPSS(lang: string | undefined, p: number): string {
  if (p <= 0) return "–";
  if (p < 0.001) return "<0.1 %";
  return `${(p * 100).toLocaleString(lang, { maximumFractionDigits: p < 0.1 ? 1 : 0 })} %`;
}

/** Badges for exploitation: "KEV" (exploited in the wild, CISA) and "Ransomware" (known use in campaigns). */
export function ExploitBadges({ intel }: { intel?: ThreatIntelInfo }) {
  const { t } = useTranslation();
  if (!intel?.kev) return null;
  const title = [intel.kevName, intel.kevAdded && t("security.intel.kevAdded", { date: intel.kevAdded }), intel.kevDue && t("security.intel.kevDue", { date: intel.kevDue })]
    .filter(Boolean)
    .join(" · ");
  return (
    <span className="nowrap">
      <span className="badge badge-down" title={title}>
        {t("security.intel.kev")}
      </span>
      {intel.ransomware && (
        <>
          {" "}
          <span className="badge badge-down" title={t("security.intel.ransomwareHint")}>
            {t("security.intel.ransomware")}
          </span>
        </>
      )}
    </span>
  );
}

/** Name of a product release, e.g. "Debian 12 (Bookworm)", ".NET 8.0 (LTS)". */
export function lifecycleName(l: Lifecycle): string {
  return l.cycleLabel.toLowerCase().startsWith(l.productLabel.toLowerCase()) ? l.cycleLabel : `${l.productLabel} ${l.cycleLabel}`;
}

/** Support badge: ended (red), ends soon (amber, with days), supported (green). */
export function SupportBadge({ l }: { l: Lifecycle | null }) {
  const { t } = useTranslation();
  if (!l) return <span className="muted small">{t("security.lifecycle.unknown")}</span>;
  if (l.status === "eol") return <span className="badge badge-down">{t("security.lifecycle.eol")}</span>;
  if (l.status === "soon") return <span className="badge badge-warn">{t("security.lifecycle.soon", { count: l.daysLeft ?? 0 })}</span>;
  return <span className="badge badge-up">{t("security.lifecycle.supported")}</span>;
}

/** Affected packages: the first one shortened, the rest behind "+N" (long names would push the other columns away). */
export function PackageList({ packages }: { packages: string[] }) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  if (packages.length === 0) return <>–</>;
  if (open) {
    return (
      <div className="pkg-list">
        {packages.map((p) => (
          <div key={p}>{p}</div>
        ))}
        <button type="button" className="link-btn" onClick={() => setOpen(false)}>
          {t("security.packagesLess")}
        </button>
      </div>
    );
  }
  const more = packages.length - 1;
  const long = packages[0].length > 40;
  return (
    <span className="pkg-collapsed">
      <span className="pkg-clip" title={packages.join("\n")}>
        {packages[0]}
      </span>
      {(more > 0 || long) && (
        <button type="button" className="link-btn" onClick={() => setOpen(true)} aria-expanded={false}>
          {more > 0 ? t("security.packagesMore", { count: more }) : t("security.packagesShow")}
        </button>
      )}
    </span>
  );
}

/** Whether Debian ships a fix, per Debian release of the affected systems ("–" without tracker data). */
export function FixState({ fix, remedy }: { fix?: DebianFix[]; remedy?: Remedy[] }) {
  const { t } = useTranslation();
  if (!fix?.length) return <RemedyState remedy={remedy} />;
  return (
    <span className="fix-states">
      {fix.map((f) => {
        const cls = f.status === "fixed" ? "badge-up" : f.status === "open" ? "badge-warn" : f.status === "notAffected" ? "badge-info" : "badge-off";
        // why there is no fix yet: postponed / ignored by Debian, or rated unimportant
        const reason =
          f.status !== "open" ? "" : f.noDsa ? t(`security.fix.noDsa.${f.noDsa}`, { defaultValue: f.noDsa }) : f.urgency === "unimportant" ? t("security.fix.unimportant") : "";
        const title = t(`security.fix.hint.${f.status}`, { release: f.release, package: f.package, version: f.fixedVersion ?? "" }) + (reason ? ` (${reason})` : "");
        return (
          <span key={f.release} className="nowrap" title={title}>
            {fix.length > 1 && <span className="muted small">{f.release}: </span>}
            <span className={`badge ${cls}`}>{t(`security.fix.${f.status}`)}</span>
            {f.status === "fixed" && f.fixedVersion && <span className="small"> {f.fixedVersion}</span>}
            {reason && <span className="muted small"> · {reason}</span>}
          </span>
        );
      })}
    </span>
  );
}

/** Fix state from Wazuh's feed: the version to update to, no fix yet, or unknown (all platforms). */
export function RemedyState({ remedy }: { remedy?: Remedy[] }) {
  const { t } = useTranslation();
  if (!remedy?.length) return <span className="muted">–</span>;
  const fixed = remedy.filter((r) => r.status === "fixed");
  const title = remedy.map((r) => t(`security.remedy.hint.${r.status}${r.status === "fixed" && !r.version ? "Newer" : ""}`, { package: r.package, version: r.version ?? "" })).join("\n");
  if (fixed.length > 0) {
    const versions = [...new Set(fixed.map((r) => r.version).filter(Boolean))];
    return (
      <span className="nowrap" title={title}>
        <span className="badge badge-up">{t("security.fix.fixed")}</span>
        <span className="small"> {versions.length ? versions.slice(0, 2).join(", ") + (versions.length > 2 ? " …" : "") : t("security.remedy.newer")}</span>
      </span>
    );
  }
  const open = remedy.some((r) => r.status === "open");
  return (
    <span className="nowrap" title={title}>
      <span className={`badge ${open ? "badge-warn" : "badge-off"}`}>{t(open ? "security.fix.open" : "security.remedy.unknown")}</span>
    </span>
  );
}

/** Counts per vulnerability severity, e.g. "2 · 15 · 30 · 4". */
export function VulnCounts({ counts }: { counts: Partial<Record<VulnSeverity, number>> }) {
  const { t } = useTranslation();
  return (
    <span className="vuln-counts">
      {(["critical", "high", "medium", "low"] as VulnSeverity[]).map((s) => (
        <span key={s} className={`vuln-count vuln-${s}`} title={t(`security.vuln.${s}`)}>
          {counts[s] ?? 0}
        </span>
      ))}
    </span>
  );
}

export function SecurityPage() {
  const { t, i18n } = useTranslation();
  const lang = i18n.resolvedLanguage;
  const errorText = useErrorText();
  const [range, setRange] = useStoredState<Range>("security.range", "24h", RANGES);
  const fetchOverview = useCallback(() => api.securityOverview(range), [range]);
  const ov = usePoll(fetchOverview, 60_000);
  const data = ov.data?.range === range ? ov.data : undefined;

  if (ov.error && !data) {
    const unavailable = ov.error instanceof ApiError && ov.error.status === 404;
    return (
      <>
        <section className="card section">
          <h2>{t("security.title")}</h2>
          <Empty>{unavailable ? t("security.unavailable") : errorText(ov.error)}</Empty>
          <p className="small">
            <a href="#/security/score">{t("score.title")}</a>
          </p>
        </section>
        <ContainerImagesCard />
        <NetworkScanCard />
        <DeviceFirmwareCard />
      </>
    );
  }

  const ev = data?.events;
  const active = data?.status?.active ?? 0;
  const agentsTotal = data ? data.agents.length : 0;
  const highEvents = (ev?.bySeverity.high ?? 0) + (ev?.bySeverity.critical ?? 0);

  return (
    <>
      <div className="toolbar">
        <h1 className="page-title">{t("security.title")}</h1>
        <span className="toolbar-spacer" />
        <a href="#/security/score" className="small">
          {t("score.title")}
        </a>
        <RangePicker value={range} onChange={setRange} />
      </div>

      <div className="tiles">
        {data?.lifecycle && (
          <Tile
            label={t("security.tiles.eol")}
            value={data.lifecycle.eol}
            sub={t("security.tiles.eolSub", { count: data.lifecycle.soon })}
            tone={data.lifecycle.eol > 0 ? "bad" : data.lifecycle.soon > 0 ? "warn" : "ok"}
            href="#/security?lifecycle=1"
          />
        )}
        {data?.exploited && (
          <Tile
            label={t("security.tiles.exploited")}
            value={data.exploited.cves}
            sub={t("security.tiles.exploitedSub", { count: data.exploited.systems })}
            tone={data.exploited.cves > 0 ? "bad" : "ok"}
            href="#/security?exploited=1"
          />
        )}
        <Tile
          label={t("security.tiles.events", { range: t(`range.${range}`) })}
          value={ev ? ev.total : "–"}
          sub={ev ? t("security.tiles.eventsHigh", { count: highEvents }) : undefined}
          tone={!ev ? "neutral" : highEvents > 0 ? "bad" : (ev.bySeverity.medium ?? 0) > 0 ? "warn" : "ok"}
        />
        <Tile
          label={t("security.tiles.critical")}
          value={data ? (data.vulns.critical ?? 0) : "–"}
          sub={data ? t("security.tiles.high", { count: data.vulns.high ?? 0 }) : undefined}
          tone={!data ? "neutral" : (data.vulns.critical ?? 0) > 0 ? "bad" : (data.vulns.high ?? 0) > 0 ? "warn" : "ok"}
        />
        <Tile
          label={t("security.tiles.agents")}
          value={data ? `${active}/${agentsTotal}` : "–"}
          sub={t("security.tiles.agentsSub")}
          tone={!data ? "neutral" : active < agentsTotal ? "warn" : "ok"}
        />
      </div>

      {data && ev && (
        <div className="grid-2 section">
          <section className="card">
            <div className="card-head">
              <h2>{t("security.eventsChart")}</h2>
            </div>
            <Chart
              times={ev.times}
              unit="count"
              bars
              height={190}
              series={LEVELS.map((l) => ({ label: t(`security.level.${l}`), values: ev.series[l] ?? [], color: LEVEL_COLORS[l] }))}
            />
          </section>
          <section className="card">
            <h2>{t("security.topRules")}</h2>
            {data.topRules.length === 0 ? (
              <Empty>{t("security.noEvents")}</Empty>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>{t("security.col.level")}</th>
                      <th>{t("security.col.rule")}</th>
                      <th className="num">{t("security.col.count")}</th>
                      <th className="num">{t("security.col.systems")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.topRules.map((r) => (
                      <tr key={r.ruleId}>
                        <td>
                          <LevelBadge level={r.level} severity={levelOf(r.level)} />
                        </td>
                        <td>
                          {r.description} <span className="muted small">#{r.ruleId}</span>
                        </td>
                        <td className="num">{r.count}</td>
                        <td className="num">{r.agents}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      )}

      {data && (
        <section className="card section">
          <h2>{t("security.systems")}</h2>
          {data.agents.length === 0 ? (
            <Empty>{t("security.noAgents")}</Empty>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>{t("security.col.system")}</th>
                    <th>{t("security.col.agent")}</th>
                    <th>{t("security.col.lastSeen")}</th>
                    <th title={t("security.vulnLegend")}>{t("security.col.vulns")}</th>
                    <th className="num">{t("security.col.eventsHigh")}</th>
                    <th className="num">{t("security.col.eventsMedium")}</th>
                  </tr>
                </thead>
                <tbody>
                  {data.agents.map((a) => (
                    <tr key={a.id}>
                      <td className="strong">{a.hostId ? <a href={`#/hosts/${a.hostId}`}>{a.name}</a> : a.name}</td>
                      <td>
                        <span className={`badge ${a.status === "active" ? "badge-up" : "badge-down"}`}>{t(`security.agentStatus.${a.status}`, { defaultValue: a.status })}</span>{" "}
                        <span className="muted small">{a.version}</span>
                      </td>
                      <td className="muted small">{formatDateTime(lang, a.lastKeepAlive || null)}</td>
                      <td>
                        <a href={`#/security?host=${encodeURIComponent(a.name)}`} onClick={() => scrollToVulns()}>
                          <VulnCounts counts={a.vulns} />
                        </a>
                      </td>
                      <td className="num">{(a.events.high ?? 0) + (a.events.critical ?? 0)}</td>
                      <td className="num">{a.events.medium ?? 0}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {data?.lifecycle && <LifecycleCard />}
      <VulnerabilitiesCard systems={data?.agents.map((a) => a.name) ?? []} />
      <ContainerImagesCard />
      <NetworkScanCard />
      <DeviceFirmwareCard />
      <EventsCard range={range} systems={data?.agents.map((a) => a.name) ?? []} />
    </>
  );
}

const levelOf = (level: number): SecLevel => (level >= 15 ? "critical" : level >= 12 ? "high" : level >= 7 ? "medium" : "low");

/** Query parameters of the hash route (#/security?host=…&exploited=1), updated on navigation. */
function useHashParams() {
  const read = () => new URLSearchParams(window.location.hash.split("?")[1] ?? "");
  const [params, setParams] = useState(read);
  useEffect(() => {
    const on = () => setParams(read());
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  return params;
}

const scrollToVulns = () => setTimeout(() => document.getElementById("vulnerabilities")?.scrollIntoView({ behavior: "smooth" }), 50);

function EventsCard({ range, systems }: { range: Range; systems: string[] }) {
  const { t, i18n } = useTranslation();
  const lang = i18n.resolvedLanguage;
  const errorText = useErrorText();
  const [minLevel, setMinLevel] = useStoredState("security.minLevel", "7", ["3", "5", "7", "10", "12"]);
  const [host, setHost] = useState("");
  const [text, setText] = useState("");
  const [open, setOpen] = useState<number | null>(null);
  const [limit, setLimit] = useState(50);
  const fetchEvents = useCallback(
    () => api.securityEvents({ range, minLevel, host: host || undefined, q: text || undefined, limit: String(limit) }),
    [range, minLevel, host, text, limit],
  );
  const events = usePoll(fetchEvents, 60_000);

  return (
    <section className="card section">
      <div className="card-head">
        <h2>{t("security.events")}</h2>
        <div className="filters">
          <select value={minLevel} onChange={(e) => setMinLevel(e.target.value as typeof minLevel)} aria-label={t("security.minLevel")}>
            {["3", "5", "7", "10", "12"].map((l) => (
              <option key={l} value={l}>
                {t("security.fromLevel", { level: l })}
              </option>
            ))}
          </select>
          <select value={host} onChange={(e) => setHost(e.target.value)} aria-label={t("security.col.system")}>
            <option value="">{t("security.allSystems")}</option>
            {systems.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
          <input type="search" placeholder={t("security.searchEvents")} defaultValue={text} onKeyDown={(e) => e.key === "Enter" && setText((e.target as HTMLInputElement).value)} onBlur={(e) => setText(e.target.value)} />
        </div>
      </div>
      {events.error && <div className="banner-error">{errorText(events.error)}</div>}
      {events.data && events.data.events.length === 0 ? (
        <Empty>{t("security.noEvents")}</Empty>
      ) : (
        events.data && (
          <>
            <p className="muted small">{t("security.eventsShown", { shown: events.data.events.length, total: events.data.total })}</p>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>{t("security.col.time")}</th>
                    <th>{t("security.col.system")}</th>
                    <th>{t("security.col.level")}</th>
                    <th>{t("security.col.event")}</th>
                    <th>MITRE ATT&amp;CK</th>
                  </tr>
                </thead>
                <tbody>
                  {events.data.events.map((e, i) => (
                    <EventRow key={i} e={e} lang={lang} open={open === i} onToggle={() => setOpen(open === i ? null : i)} />
                  ))}
                </tbody>
              </table>
            </div>
            {events.data.events.length < events.data.total && limit < 500 && (
              <button type="button" className="btn btn-small" onClick={() => setLimit(Math.min(limit + 100, 500))}>
                {t("security.showMore")}
              </button>
            )}
          </>
        )
      )}
    </section>
  );
}

function EventRow({ e, lang, open, onToggle }: { e: SecEvent; lang?: string; open: boolean; onToggle: () => void }) {
  const { t } = useTranslation();
  return (
    <>
      <tr className="clickable" onClick={onToggle}>
        <td className="muted small nowrap">{formatDateTime(lang, e.time)}</td>
        <td className="strong">{e.hostId ? <a href={`#/hosts/${e.hostId}`} onClick={(ev) => ev.stopPropagation()}>{e.agent}</a> : e.agent}</td>
        <td>
          <LevelBadge level={e.level} severity={e.severity} />
        </td>
        <td>{e.description}</td>
        <td className="small">
          {(e.mitre ?? []).map((m) => (
            <a key={m} href={`https://attack.mitre.org/techniques/${m.replace(".", "/")}/`} target="_blank" rel="noreferrer" onClick={(ev) => ev.stopPropagation()} className="mitre">
              {m}
            </a>
          ))}
          {e.tactics && e.tactics.length > 0 && <span className="muted"> {e.tactics.join(", ")}</span>}
        </td>
      </tr>
      {open && (
        <tr className="row-detail">
          <td colSpan={5}>
            <div className="small">
              <span className="muted">{t("security.col.rule")}:</span> #{e.ruleId} · <span className="muted">{t("security.location")}:</span> {e.location || "–"}
              {e.groups && e.groups.length > 0 && <span className="muted"> · {e.groups.join(", ")}</span>}
            </div>
            {e.fullLog && <pre className="code log-line">{e.fullLog}</pre>}
          </td>
        </tr>
      )}
    </>
  );
}

/** Operating systems and tracked software with their end of vendor support. */
function LifecycleCard() {
  const { t } = useTranslation();
  const errorText = useErrorText();
  const hashParams = useHashParams();
  const [all, setAll] = useStoredState("security.lifecycleAll", "0", ["0", "1"]);
  useEffect(() => {
    if (hashParams.get("lifecycle") === "1") {
      setTimeout(() => document.getElementById("lifecycle")?.scrollIntoView({ behavior: "smooth" }), 50);
    }
  }, [hashParams]);
  const fetchLc = useCallback(() => api.securityLifecycle(), []);
  const lc = usePoll(fetchLc, 600_000);
  const items = (lc.data?.items ?? []).filter((i) => all === "1" || i.lifecycle?.status === "eol" || i.lifecycle?.status === "soon");
  return (
    <section className="card section" id="lifecycle">
      <div className="card-head">
        <h2>{t("security.lifecycle.title")}</h2>
        <div className="filters">
          <label className="check small">
            <input type="checkbox" checked={all === "1"} onChange={(e) => setAll(e.target.checked ? "1" : "0")} />
            {t("security.lifecycle.showAll")}
          </label>
        </div>
      </div>
      <p className="muted small">{t("security.lifecycle.hint")}</p>
      {lc.error && <div className="banner-error">{errorText(lc.error)}</div>}
      {lc.data && items.length === 0 ? (
        <Empty>{all === "1" ? t("security.lifecycle.none") : t("security.lifecycle.allSupported")}</Empty>
      ) : (
        lc.data && (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t("security.col.system")}</th>
                  <th>{t("security.lifecycle.product")}</th>
                  <th>{t("security.lifecycle.installed")}</th>
                  <th>{t("security.lifecycle.until")}</th>
                  <th>{t("security.lifecycle.status")}</th>
                </tr>
              </thead>
              <tbody>
                {items.map((i) => (
                  <LifecycleRow key={`${i.agent}|${i.kind}|${i.lifecycle?.product ?? i.name}|${i.lifecycle?.cycle ?? ""}`} i={i} />
                ))}
              </tbody>
            </table>
          </div>
        )
      )}
    </section>
  );
}

function LifecycleRow({ i, noSystem }: { i: LifecycleItem; noSystem?: boolean }) {
  const { t } = useTranslation();
  return (
    <tr>
      {!noSystem && <td className="strong">{i.hostId ? <a href={`#/hosts/${i.hostId}`}>{i.agent}</a> : i.agent}</td>}
      <td>
        {i.lifecycle ? lifecycleName(i.lifecycle) : i.name}
        <span className="muted small"> · {t(`security.lifecycle.kind.${i.kind}`)}</span>
      </td>
      <td className="small">
        <span className="pkg-clip-inline" title={i.version ? `${i.name} ${i.version}` : i.name}>
          {i.kind === "os" ? i.name : `${i.name}${i.version ? ` ${i.version}` : ""}`}
        </span>
      </td>
      <td className="nowrap">{i.lifecycle?.eol ?? (i.lifecycle ? t("security.lifecycle.noDate") : "–")}</td>
      <td>
        <SupportBadge l={i.lifecycle} />
      </td>
    </tr>
  );
}

function VulnerabilitiesCard({ systems }: { systems: string[] }) {
  const { t, i18n } = useTranslation();
  const lang = i18n.resolvedLanguage;
  const errorText = useErrorText();
  const hashParams = useHashParams();
  const [host, setHost] = useState(hashParams.get("host") ?? "");
  // links from the security score name the tenant too: the same host name can exist in several tenants
  const tenant = host && host === hashParams.get("host") ? (hashParams.get("tenant") ?? "") : "";
  const [exploited, setExploited] = useState(hashParams.get("exploited") === "1");
  useEffect(() => {
    if (hashParams.get("exploited") === "1") {
      setExploited(true);
      scrollToVulns();
    }
  }, [hashParams]);
  const [sort, setSort] = useStoredState("security.vulnSort", "priority", ["priority", "severity"]);
  const [sev, setSev] = useState<VulnSeverity[]>(["critical", "high"]);
  const [text, setText] = useState("");
  const fetchVulns = useCallback(
    () =>
      api.securityVulns({
        tenant: tenant || undefined,
        host: host || undefined,
        // exploited vulnerabilities are shown whatever their CVSS severity
        severity: exploited ? undefined : sev.join(",") || undefined,
        q: text || undefined,
        exploited: exploited ? "1" : undefined,
        sort,
      }),
    [tenant, host, sev, text, exploited, sort],
  );
  const vulns = usePoll(fetchVulns, 300_000);
  const intelOn = !!vulns.data?.intel?.enabled && (vulns.data.intel.kevCount > 0 || vulns.data.intel.epssCount > 0);
  const toggle = (s: VulnSeverity) => setSev(sev.includes(s) ? sev.filter((x) => x !== s) : [...sev, s]);

  return (
    <section className="card section" id="vulnerabilities">
      <div className="card-head">
        <h2>{t("security.vulnerabilities")}</h2>
        <div className="filters">
          <label className="check small">
            <input type="checkbox" checked={exploited} onChange={(e) => setExploited(e.target.checked)} />
            {t("security.intel.onlyExploited")}
          </label>
          <div className="segmented" role="group" aria-label={t("security.col.severity")}>
            {VULN_SEVERITIES.map((s) => (
              <button key={s} type="button" disabled={exploited} className={sev.includes(s) && !exploited ? "active" : ""} aria-pressed={sev.includes(s) && !exploited} onClick={() => toggle(s)}>
                {t(`security.vuln.${s}`)}
              </button>
            ))}
          </div>
          <select value={host} onChange={(e) => setHost(e.target.value)} aria-label={t("security.col.system")}>
            <option value="">{t("security.allSystems")}</option>
            {systems.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
          <input type="search" placeholder={t("security.searchVulns")} defaultValue={text} onKeyDown={(e) => e.key === "Enter" && setText((e.target as HTMLInputElement).value)} onBlur={(e) => setText(e.target.value)} />
          <select value={sort} onChange={(e) => setSort(e.target.value as typeof sort)} aria-label={t("security.intel.sort")}>
            <option value="priority">{t("security.intel.sortPriority")}</option>
            <option value="severity">{t("security.intel.sortSeverity")}</option>
          </select>
        </div>
      </div>
      <p className="muted small">
        {t("security.vulnHint")} {intelOn ? t("security.intel.hint") : t("security.intel.off")}
      </p>
      {vulns.error && <div className="banner-error">{errorText(vulns.error)}</div>}
      {vulns.data && vulns.data.vulnerabilities.length === 0 ? (
        <Empty>{exploited ? t("security.intel.noneExploited") : t("security.noVulns")}</Empty>
      ) : (
        vulns.data && (
          <>
            <p className="muted small">{t("security.vulnsShown", { shown: vulns.data.vulnerabilities.length, total: vulns.data.total })}</p>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>CVE</th>
                    <th>{t("security.col.severity")}</th>
                    <th className="num">CVSS</th>
                    <th title={t("security.intel.exploitHint")}>{t("security.intel.col")}</th>
                    <th className="num" title={t("security.intel.epssHint")}>
                      EPSS
                    </th>
                    <th>{t("security.col.packages")}</th>
                    <th title={t("security.fix.colHint")}>{t("security.fix.col")}</th>
                    <th>{t("security.col.systems")}</th>
                    <th>{t("security.col.published")}</th>
                  </tr>
                </thead>
                <tbody>
                  {vulns.data.vulnerabilities.map((v) => (
                    <tr key={v.id}>
                      <td className="strong nowrap">
                        {v.reference ? (
                          <a href={v.reference} target="_blank" rel="noreferrer">
                            {v.id}
                          </a>
                        ) : (
                          v.id
                        )}
                      </td>
                      <td>
                        <VulnBadge severity={v.severity} />
                      </td>
                      <td className="num">{v.score ? v.score.toFixed(1) : "–"}</td>
                      <td>
                        <ExploitBadges intel={v.intel} />
                      </td>
                      <td className="num nowrap" title={v.intel?.epssScored ? t("security.intel.percentile", { p: Math.round((v.intel.epssPercentile ?? 0) * 100) }) : undefined}>
                        {v.intel?.epssScored ? formatEPSS(lang, v.intel.epss) : "–"}
                      </td>
                      <td className="small">
                        <PackageList packages={v.packages} />
                      </td>
                      <td>
                        <FixState fix={v.fix} remedy={v.remedy} />
                      </td>
                      <td className="small">
                        {v.systems.map((s, i) => (
                          <span key={s.agent}>
                            {i > 0 && ", "}
                            {s.hostId ? <a href={`#/hosts/${s.hostId}`}>{s.agent}</a> : s.agent}
                          </span>
                        ))}
                      </td>
                      <td className="muted small nowrap">{v.published ?? "–"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )
      )}
    </section>
  );
}

/** Security section of a system's detail page (only when the system has a Wazuh agent). */
export function HostSecurityCard({ hostId, host }: { hostId: number; host: string }) {
  const { t, i18n } = useTranslation();
  const lang = i18n.resolvedLanguage;
  const fetchSec = useCallback(() => api.hostSecurity(hostId), [hostId]);
  const sec = usePoll(fetchSec, 120_000);
  const d = sec.data;
  if (!d || !d.available || (!d.agent && !Object.keys(d.vulns ?? {}).length)) return null;
  const events = d.events ?? {};
  return (
    <section className="card section">
      <div className="card-head">
        <h2>{t("security.host.title")}</h2>
        <a className="small" href={`#/security?host=${encodeURIComponent(host)}`}>
          {t("security.host.all")}
        </a>
      </div>
      <div className="facts">
        <div className="fact">
          <span className="muted small">{t("security.col.agent")}</span>
          {d.agent ? (
            <span>
              <span className={`badge ${d.agent.status === "active" ? "badge-up" : "badge-down"}`}>{t(`security.agentStatus.${d.agent.status}`, { defaultValue: d.agent.status })}</span>{" "}
              <span className="muted small">
                {d.agent.version} · {formatDateTime(lang, d.agent.lastKeepAlive || null)}
              </span>
            </span>
          ) : (
            <span className="muted">{t("security.host.noAgent")}</span>
          )}
        </div>
        <div className="fact">
          <span className="muted small" title={t("security.vulnLegend")}>
            {t("security.host.vulns")}
          </span>
          <VulnCounts counts={d.vulns ?? {}} />
        </div>
        <div className="fact">
          <span className="muted small">{t("security.host.events24h")}</span>
          <span>
            {LEVELS.map((l) => (
              <span key={l} className="small" style={{ marginRight: 10 }}>
                <span className="light-dot" style={{ background: LEVEL_COLORS[l] }} /> {events[l] ?? 0}
              </span>
            ))}
          </span>
        </div>
      </div>
      {(d.lifecycle ?? []).length > 0 && (
        <div className="subsection">
          <h3>{t("security.lifecycle.title")}</h3>
          <div className="table-wrap">
            <table>
              <tbody>
                {d.lifecycle!.map((i) => (
                  <LifecycleRow key={`${i.kind}|${i.lifecycle?.product ?? i.name}|${i.lifecycle?.cycle ?? ""}`} i={i} noSystem />
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
      {(d.exploited ?? []).length > 0 && (
        <div className="banner-error">
          {t("security.host.exploited", { count: d.exploited!.length })}{" "}
          {d.exploited!.map((id, i) => (
            <span key={id}>
              {i > 0 && ", "}
              <a href={`https://nvd.nist.gov/vuln/detail/${id}`} target="_blank" rel="noreferrer">
                {id}
              </a>
            </span>
          ))}
        </div>
      )}
      {(d.recent ?? []).length > 0 && (
        <div className="subsection">
          <h3>{t("security.host.recent")}</h3>
          <ul className="plain-list">
            {d.recent!.map((e, i) => (
              <li key={i}>
                <LevelBadge level={e.level} severity={e.severity} /> <span className="muted small">{formatDateTime(lang, e.time)}</span> {e.description}
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}

/** Short name of an image: its first tag, or the start of its ID. */
export function imageName(im: Pick<ContainerImage, "tags" | "imageId">): string {
  return im.tags[0] ?? im.imageId.replace(/^sha256:/, "").slice(0, 12);
}

/** Tags, digest and containers of an image, as one compact cell. */
function ImageCell({ im, withHost }: { im: ContainerImage; withHost?: boolean }) {
  const { t } = useTranslation();
  const digest = im.digests[0]?.split("@")[1];
  return (
    <div className="small">
      <span className="strong">{imageName(im)}</span>
      {im.tags.length > 1 && <span className="muted"> +{im.tags.slice(1).join(", ")}</span>}
      {withHost && (
        <span className="muted">
          {" · "}
          {im.hostId ? <a href={`#/hosts/${im.hostId}`}>{im.host}</a> : im.host}
        </span>
      )}
      <div className="muted" title={im.imageId}>
        {digest ? `${digest.slice(0, 19)}…` : `${t("security.images.id")} ${im.imageId.replace(/^sha256:/, "").slice(0, 12)}`}
      </div>
      {im.containers.length > 0 && (
        <div>
          {im.containers.map((c, i) => (
            <span key={c.name}>
              {i > 0 && ", "}
              <span className={c.running ? "" : "muted"} title={c.running ? t("security.images.running") : t("security.images.stopped")}>
                {c.name}
                {c.running ? " ●" : ""}
              </span>
            </span>
          ))}
        </div>
      )}
    </div>
  );
}

/** Scan state of an image: when, errors, SBOM download. */
function ScanState({ im }: { im: ContainerImage }) {
  const { t, i18n } = useTranslation();
  return (
    <div className="small">
      {im.scannedAt ? <span className="muted">{formatDateTime(i18n.resolvedLanguage, im.scannedAt)}</span> : <span className="muted">{t("security.images.notScanned")}</span>}
      {im.scanError && <div className="field-error">{t(`security.images.error.${im.scanError}`)}</div>}
      {im.hasSbom && (
        <div>
          <a href={imageSbomURL(im.id)} download>
            {t("security.images.sbom", { count: im.sbomComponents })}
          </a>
        </div>
      )}
    </div>
  );
}

function HostStatus({ h }: { h: Pick<ImageHost, "status" | "trivyVersion"> }) {
  const { t } = useTranslation();
  if (h.status === "ok") return <span className="badge badge-up">Trivy {h.trivyVersion ?? ""}</span>;
  return (
    <span className={`badge ${h.status === "trivy_missing" ? "badge-warn" : "badge-down"}`} title={t(`security.images.status.${h.status}Hint`)}>
      {t(`security.images.status.${h.status}`)}
    </span>
  );
}

/** Container image scanning (Trivy on the agents): images and their vulnerabilities, independent of Wazuh. */
function ContainerImagesCard() {
  const { t, i18n } = useTranslation();
  const lang = i18n.resolvedLanguage;
  const errorText = useErrorText();
  const fetchImages = useCallback(() => api.images(), []);
  const images = usePoll(fetchImages, 300_000);
  const [system, setSystem] = useState("");
  const [exploited, setExploited] = useState(false);
  const [running, setRunning] = useState(true);
  const [sev, setSev] = useState<VulnSeverity[]>(["critical", "high"]);
  const [text, setText] = useState("");
  const [tenant, host] = system ? system.split("|") : [undefined, undefined];
  const fetchVulns = useCallback(
    () =>
      api.imageVulns({
        tenant,
        host,
        severity: exploited ? undefined : sev.join(",") || undefined,
        q: text || undefined,
        exploited: exploited ? "1" : undefined,
        running: running ? "1" : undefined,
      }),
    [tenant, host, sev, text, exploited, running],
  );
  const vulns = usePoll(fetchVulns, 300_000);
  const d = images.data;
  if (!d || d.hosts.length === 0) return null; // no system has the module "Container image scanning"
  const toggle = (s: VulnSeverity) => setSev(sev.includes(s) ? sev.filter((x) => x !== s) : [...sev, s]);
  const shown = d.images.filter((im) => !system || `${im.tenant}|${im.host}` === system);

  return (
    <section className="card section" id="images">
      <div className="card-head">
        <h2>{t("security.images.title")}</h2>
        <div className="filters">
          <select value={system} onChange={(e) => setSystem(e.target.value)} aria-label={t("security.col.system")}>
            <option value="">{t("security.allSystems")}</option>
            {d.hosts.map((h) => (
              <option key={`${h.tenant}|${h.host}`} value={`${h.tenant}|${h.host}`}>
                {h.host}
              </option>
            ))}
          </select>
        </div>
      </div>
      <p className="muted small">{t("security.images.hint")}</p>
      {images.error && <div className="banner-error">{errorText(images.error)}</div>}
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>{t("security.col.system")}</th>
              <th>{t("security.images.scanner")}</th>
              <th className="num">{t("security.images.count")}</th>
              <th>{t("security.images.reported")}</th>
            </tr>
          </thead>
          <tbody>
            {d.hosts
              .filter((h) => !system || `${h.tenant}|${h.host}` === system)
              .map((h) => (
                <tr key={`${h.tenant}|${h.host}`}>
                  <td className="strong">{h.hostId ? <a href={`#/hosts/${h.hostId}`}>{h.host}</a> : h.host}</td>
                  <td>
                    <HostStatus h={h} />
                  </td>
                  <td className="num">{h.images}</td>
                  <td className="muted small">{formatDateTime(lang, h.reportedAt)}</td>
                </tr>
              ))}
          </tbody>
        </table>
      </div>
      {shown.length > 0 && (
        <div className="subsection">
          <h3>{t("security.images.images")}</h3>
          <ImageTable images={shown} withHost={!system} />
        </div>
      )}
      <div className="subsection">
        <div className="card-head">
          <h3>{t("security.images.vulns")}</h3>
          <div className="filters">
            <label className="check small">
              <input type="checkbox" checked={running} onChange={(e) => setRunning(e.target.checked)} />
              {t("security.images.onlyRunning")}
            </label>
            <label className="check small">
              <input type="checkbox" checked={exploited} onChange={(e) => setExploited(e.target.checked)} />
              {t("security.intel.onlyExploited")}
            </label>
            <div className="segmented" role="group" aria-label={t("security.col.severity")}>
              {VULN_SEVERITIES.map((s) => (
                <button key={s} type="button" disabled={exploited} className={sev.includes(s) && !exploited ? "active" : ""} aria-pressed={sev.includes(s) && !exploited} onClick={() => toggle(s)}>
                  {t(`security.vuln.${s}`)}
                </button>
              ))}
            </div>
            <input type="search" placeholder={t("security.images.search")} defaultValue={text} onKeyDown={(e) => e.key === "Enter" && setText((e.target as HTMLInputElement).value)} onBlur={(e) => setText(e.target.value)} />
          </div>
        </div>
        {vulns.error && <div className="banner-error">{errorText(vulns.error)}</div>}
        {vulns.data && vulns.data.vulnerabilities.length === 0 ? (
          <Empty>{exploited ? t("security.intel.noneExploited") : t("security.noVulns")}</Empty>
        ) : (
          vulns.data && (
            <>
              <p className="muted small">{t("security.images.vulnsShown", { shown: vulns.data.vulnerabilities.length, total: vulns.data.total })}</p>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>CVE</th>
                      <th>{t("security.col.severity")}</th>
                      <th className="num">CVSS</th>
                      <th title={t("security.intel.exploitHint")}>{t("security.intel.col")}</th>
                      <th className="num" title={t("security.intel.epssHint")}>
                        EPSS
                      </th>
                      <th>{t("security.images.package")}</th>
                      <th>{t("security.images.fixedIn")}</th>
                      <th>{t("security.images.image")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {vulns.data.vulnerabilities.map((v) => (
                      <tr key={`${v.image.id}|${v.id}|${v.package}|${v.installed}`}>
                        <td className="strong nowrap" title={v.title}>
                          {v.reference ? (
                            <a href={v.reference} target="_blank" rel="noreferrer">
                              {v.id}
                            </a>
                          ) : (
                            v.id
                          )}
                        </td>
                        <td>
                          <VulnBadge severity={v.severity} />
                        </td>
                        <td className="num">{v.score ? v.score.toFixed(1) : "–"}</td>
                        <td>
                          <ExploitBadges intel={v.intel} />
                        </td>
                        <td className="num nowrap" title={v.intel?.epssScored ? t("security.intel.percentile", { p: Math.round((v.intel.epssPercentile ?? 0) * 100) }) : undefined}>
                          {v.intel?.epssScored ? formatEPSS(lang, v.intel.epss) : "–"}
                        </td>
                        <td className="small">
                          {v.package} <span className="muted">{v.installed}</span>
                        </td>
                        <td className="small">{v.fixed ? <span className="badge badge-up">{v.fixed}</span> : <span className="muted">{t("security.images.noFix")}</span>}</td>
                        <td>
                          <ImageCell im={v.image} withHost />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )
        )}
      </div>
    </section>
  );
}

const NETWORK_SEVERITIES: VulnSeverity[] = ["critical", "high", "medium", "low"];

/** Where a network finding belongs: the system page for agent hosts, else the system's name. */
function NetworkSystem({ v }: { v: NetworkVuln }) {
  const { t } = useTranslation();
  if (!v.systemKind) {
    return <span className="muted small">{v.ambiguous ? t("security.network.ambiguous") : t("security.network.noSystem")}</span>;
  }
  return (
    <>
      {v.systemKind === "host" ? <a href={`#/hosts/${v.systemId}`}>{v.system}</a> : v.system}
      <div className="muted small">
        {t(`security.network.kind.${v.systemKind}`)}
        {v.tenant ? ` · ${v.tenant}` : ""}
      </div>
    </>
  );
}

/** Network vulnerability scans (Greenbone / OpenVAS): results of the last reports, matched to the monitored systems. */
function NetworkScanCard() {
  const { t, i18n } = useTranslation();
  const lang = i18n.resolvedLanguage;
  const errorText = useErrorText();
  const [match, setMatch] = useState<"" | "matched" | "unmatched">("");
  const [exploited, setExploited] = useState(false);
  const [sev, setSev] = useState<VulnSeverity[]>(["critical", "high"]);
  const [text, setText] = useState("");
  const [open, setOpen] = useState<number>();
  const fetchVulns = useCallback(
    () =>
      api.networkVulns({
        severity: exploited ? undefined : sev.join(",") || undefined,
        q: text || undefined,
        exploited: exploited ? "1" : undefined,
        match: match || undefined,
      }),
    [sev, text, exploited, match],
  );
  const vulns = usePoll(fetchVulns, 300_000);
  const d = vulns.data;
  if (!d) return null; // not loaded (or failed: other cards show the connection state)
  if (d.connections.length === 0 && d.total === 0) return null; // no Greenbone connection
  const toggle = (s: VulnSeverity) => setSev(sev.includes(s) ? sev.filter((x) => x !== s) : [...sev, s]);
  const count = (m: Partial<Record<VulnSeverity, number>>) => (m.critical ?? 0) + (m.high ?? 0);

  return (
    <section className="card section" id="network">
      <div className="card-head">
        <h2>{t("security.network.title")}</h2>
        <div className="filters">
          <select value={match} onChange={(e) => setMatch(e.target.value as typeof match)} aria-label={t("security.network.match")}>
            <option value="">{t("security.network.matchAll")}</option>
            <option value="matched">{t("security.network.matchMatched")}</option>
            <option value="unmatched">{t("security.network.matchUnmatched")}</option>
          </select>
        </div>
      </div>
      <p className="muted small">{t("security.network.hint")}</p>
      {vulns.error && <div className="banner-error">{errorText(vulns.error)}</div>}
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>{t("security.network.connection")}</th>
              <th>{t("security.network.lastImport")}</th>
              <th className="num">{t("security.network.results")}</th>
            </tr>
          </thead>
          <tbody>
            {d.connections.map((c) => (
              <tr key={c.id}>
                <td className="strong">
                  {c.name}
                  {c.tenant && <div className="muted small">{c.tenant}</div>}
                </td>
                <td className="small">
                  {c.lastSuccessAt ? formatDateTime(lang, c.lastSuccessAt) : <span className="muted">{t("security.network.never")}</span>}
                  {c.failing && <div className="badge badge-warn">{t("security.network.failing")}</div>}
                  {c.truncated && <div className="badge badge-warn">{t("security.network.truncated")}</div>}
                </td>
                <td className="num">{c.results || "–"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="muted small">{t("security.network.summary", { matched: count(d.counts.matched), unmatched: count(d.counts.unmatched) })}</p>
      <div className="subsection">
        <div className="card-head">
          <h3>{t("security.network.findings")}</h3>
          <div className="filters">
            <label className="check small">
              <input type="checkbox" checked={exploited} onChange={(e) => setExploited(e.target.checked)} />
              {t("security.intel.onlyExploited")}
            </label>
            <div className="segmented" role="group" aria-label={t("security.col.severity")}>
              {NETWORK_SEVERITIES.map((s) => (
                <button key={s} type="button" disabled={exploited} className={sev.includes(s) && !exploited ? "active" : ""} aria-pressed={sev.includes(s) && !exploited} onClick={() => toggle(s)}>
                  {t(`security.vuln.${s}`)}
                </button>
              ))}
            </div>
            <input type="search" placeholder={t("security.network.search")} defaultValue={text} onKeyDown={(e) => e.key === "Enter" && setText((e.target as HTMLInputElement).value)} onBlur={(e) => setText(e.target.value)} />
          </div>
        </div>
        {d.vulnerabilities.length === 0 ? (
          <Empty>{exploited ? t("security.intel.noneExploited") : t("security.noVulns")}</Empty>
        ) : (
          <>
            <p className="muted small">{t("security.images.vulnsShown", { shown: d.vulnerabilities.length, total: d.total })}</p>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>{t("security.network.finding")}</th>
                    <th>{t("security.col.severity")}</th>
                    <th className="num">CVSS</th>
                    <th title={t("security.intel.exploitHint")}>{t("security.intel.col")}</th>
                    <th className="num" title={t("security.intel.epssHint")}>
                      EPSS
                    </th>
                    <th>{t("security.network.address")}</th>
                    <th>{t("security.col.system")}</th>
                    <th className="num" title={t("security.network.qodHint")}>
                      QoD
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {d.vulnerabilities.map((v) => (
                    <tr key={v.id}>
                      <td className="wrap">
                        <button type="button" className="link-btn strong" aria-expanded={open === v.id} onClick={() => setOpen(open === v.id ? undefined : v.id)}>
                          {v.name}
                        </button>
                        {v.cves.length > 0 && (
                          <div className="small">
                            {v.cves.slice(0, 6).map((c) => (
                              <span key={c} className={v.exploitedCves?.includes(c) ? "badge badge-down" : "muted"}>
                                {c}{" "}
                              </span>
                            ))}
                            {v.cves.length > 6 && <span className="muted">+{v.cves.length - 6}</span>}
                          </div>
                        )}
                        {open === v.id && (
                          <div className="small">
                            {v.solution && (
                              <p>
                                <span className="strong">{t("security.network.solution")}</span>
                                {v.solutionType && <span className="muted"> ({v.solutionType})</span>}: {v.solution}
                              </p>
                            )}
                            <p className="muted">
                              OID {v.oid}
                              {v.task && ` · ${t("security.network.task")}: ${v.task}`} · {v.connectionName} · {t("security.network.firstSeen")} {formatDateTime(lang, v.firstSeen)}
                            </p>
                          </div>
                        )}
                      </td>
                      <td>
                        <VulnBadge severity={v.severity} />
                      </td>
                      <td className="num">{v.score.toFixed(1)}</td>
                      <td>
                        <ExploitBadges intel={v.intel} />
                      </td>
                      <td className="num nowrap">{v.intel?.epssScored ? formatEPSS(lang, v.intel.epss) : "–"}</td>
                      <td className="small nowrap">
                        {v.ip} <span className="muted">{v.port}</span>
                        {v.hostname && <div className="muted">{v.hostname}</div>}
                      </td>
                      <td>
                        <NetworkSystem v={v} />
                      </td>
                      <td className="num">{v.qod}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
      </div>
    </section>
  );
}

function ImageTable({ images, withHost }: { images: ContainerImage[]; withHost?: boolean }) {
  const { t } = useTranslation();
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>{t("security.images.image")}</th>
            <th>{t("security.images.os")}</th>
            <th title={t("security.vulnLegend")}>{t("security.col.vulns")}</th>
            <th className="num" title={t("security.images.fixableHint")}>
              {t("security.images.fixable")}
            </th>
            <th>{t("security.images.scanned")}</th>
          </tr>
        </thead>
        <tbody>
          {images.map((im) => (
            <tr key={im.id}>
              <td>
                <ImageCell im={im} withHost={withHost} />
              </td>
              <td className="small muted">{im.os || "–"}</td>
              <td>{im.scannedAt ? <VulnCounts counts={im.vulns} /> : "–"}</td>
              <td className="num">{im.scannedAt ? im.fixable : "–"}</td>
              <td>
                <ScanState im={im} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** Container images of a system (module "Container image scanning"). */
export function HostImagesCard({ hostId }: { hostId: number }) {
  const { t, i18n } = useTranslation();
  const fetchImages = useCallback(() => api.hostImages(hostId), [hostId]);
  const res = usePoll(fetchImages, 300_000);
  const d = res.data;
  if (!d?.status) return null;
  return (
    <section className="card section">
      <div className="card-head">
        <h2>{t("security.images.title")}</h2>
        <span className="small">
          <HostStatus h={d.status} /> <span className="muted">{formatDateTime(i18n.resolvedLanguage, d.status.reportedAt)}</span>
        </span>
      </div>
      {d.status.status !== "ok" && <p className="muted small">{t(`security.images.status.${d.status.status}Hint`)}</p>}
      {d.images.length === 0 ? <Empty>{t("security.images.none")}</Empty> : <ImageTable images={d.images} />}
      <p className="small">
        <a href="#/security">{t("security.images.allFindings")}</a>
      </p>
    </section>
  );
}
