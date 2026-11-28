// SPDX-License-Identifier: AGPL-3.0-only
import { useCallback, useMemo } from "react";
import { useTranslation } from "react-i18next";
import { api, type Host, type Overview, type Stats, type TopEntry, type User } from "../api";
import { Chart } from "../components/Chart";
import { ComponentsPanel } from "../components/ComponentsPanel";
import { HostsTable } from "../components/HostsTable";
import { MaintenanceBanner, useMaintenance } from "../components/Maintenance";
import { Empty, RangePicker, RANGES, Tile, UsageBar, useStoredState, type Range } from "../components/widgets";
import { formatValue, usageTone } from "../format";
import { navigate } from "../router";
import { usePoll } from "../usePoll";
import { StatusBoard } from "../components/StatusBoard";

const POLL_MS = 15_000;
const OVERVIEW_POLL_MS = 30_000;

export const SEVERITY_COLORS = { critical: "#dc2626", warning: "#d97706", info: "#2563eb" };
export const LOG_COLORS = { error: "#dc2626", warning: "#d97706", info: "#64748b" };

/** Finds the registry entry for a tenant/host pair (for links to the detail page). */
export function hostLink(hosts: Host[] | undefined, tenant: string, host: string) {
  const h = hosts?.find((x) => x.tenant === tenant && x.host === host);
  return h ? `#/hosts/${h.id}` : undefined;
}

export function Dashboard({ user }: { user: User }) {
  const { t, i18n } = useTranslation();
  const lang = i18n.resolvedLanguage;
  const [range, setRange] = useStoredState<Range>("overview.range", "24h", RANGES);
  const status = usePoll(api.status, POLL_MS);
  const hosts = usePoll(api.hosts, POLL_MS);
  const fetchAlerts = useCallback(() => api.alerts(), []);
  const alerts = usePoll(fetchAlerts, POLL_MS);
  const fetchOverview = useCallback(() => api.overview(range), [range]);
  const overview = usePoll(fetchOverview, OVERVIEW_POLL_MS);
  const maintenance = useMaintenance();
  const ov = overview.data?.range === range ? overview.data : undefined;

  const firing = alerts.data?.open.filter((a) => a.status === "firing") ?? [];
  const critical = firing.filter((a) => a.severity === "critical").length;
  const components = status.data?.components ?? [];
  const compUp = components.filter((c) => c.state === "up").length;
  const compActive = components.filter((c) => c.state !== "disabled").length;
  const wazuh = components.find((c) => c.id === "wazuh");
  const c = ov?.counts;

  const time = status.updatedAt ? new Intl.DateTimeFormat(lang, { timeStyle: "medium" }).format(status.updatedAt) : "–";
  const ratio = (a?: number, b?: number) => (a === undefined || b === undefined ? "–" : `${a}/${b}`);

  return (
    <>
      {status.error && !status.data && <div className="banner-error">{t("errors.api")}</div>}
      <MaintenanceBanner windows={maintenance.data?.windows} />

      <div className="toolbar">
        <RangePicker value={range} onChange={setRange} />
        <span className="toolbar-spacer" />
        <span className="muted small">{t("app.lastUpdate", { time })}</span>
        <button
          type="button"
          className="btn"
          onClick={() => {
            status.refresh();
            hosts.refresh();
            alerts.refresh();
            overview.refresh();
          }}
        >
          {t("app.refresh")}
        </button>
      </div>

      <div className="tiles">
        <Tile
          href="#/alerts"
          label={t("summary.alerts")}
          value={alerts.data ? firing.length : "–"}
          sub={critical > 0 ? t("summary.criticalCount", { count: critical }) : undefined}
          tone={firing.length === 0 ? "ok" : critical ? "bad" : "warn"}
        />
        <Tile
          label={t("summary.systems")}
          value={ratio(c?.systemsOnline, c?.systems)}
          sub={t("summary.online")}
          tone={!c ? "neutral" : c.systemsOnline < c.systems ? "bad" : "ok"}
        />
        <Tile
          href="#/checks"
          label={t("summary.devices")}
          value={ratio(c?.devicesUp, c?.devices)}
          sub={t("summary.reachable")}
          tone={!c || c.devices === 0 ? "neutral" : c.devicesUp < c.devices ? "bad" : "ok"}
        />
        <Tile
          href="#/checks"
          label={t("summary.checks")}
          value={ratio(c?.checksOk, c?.checks)}
          sub={t("summary.passing")}
          tone={!c || c.checks === 0 ? "neutral" : c.checksOk < c.checks ? "bad" : "ok"}
        />
        <Tile
          href={`#/logs?range=${range}&level=error`}
          label={t("summary.logErrors", { range: t(`range.${range}`) })}
          value={c ? formatValue(lang, c.logErrors, "count") : "–"}
          sub={c ? t("summary.logWarnings", { count: c.logWarnings }) : undefined}
          tone={!c ? "neutral" : c.logErrors > 0 ? "warn" : "ok"}
        />
        <Tile
          href="#/alerts"
          label={t("summary.alertsFired", { range: t(`range.${range}`) })}
          value={c ? c.alertsFired : "–"}
          tone={!c ? "neutral" : c.alertsFired > 0 ? "warn" : "ok"}
        />
        <Tile label={t("summary.components")} value={`${compUp}/${compActive}`} tone={compUp === compActive ? "ok" : "bad"} />
        <Tile
          label={t("summary.securityAgents")}
          value={wazuh?.details?.agents_total !== undefined ? `${wazuh.details.agents_active ?? 0}/${wazuh.details.agents_total}` : "–"}
          tone="neutral"
        />
      </div>

      <StatusBoard hosts={hosts.data?.hosts} alerts={alerts.data?.open} />

      {overview.error && !ov && <div className="banner-error">{t("overview.unavailable")}</div>}
      {ov && <OverviewCharts ov={ov} hosts={hosts.data?.hosts} range={range} />}

      <div className="grid">
        <ComponentsPanel components={components} />
        <HostsTable
          hosts={hosts.data?.hosts}
          usage={ov?.usage}
          unavailable={!!hosts.error}
          canDelete={user.role === "admin"}
          onChanged={hosts.refresh}
        />
      </div>
    </>
  );
}

function OverviewCharts({ ov, hosts, range }: { ov: Overview; hosts?: Host[]; range: Range }) {
  const { t, i18n } = useTranslation();
  const lang = i18n.resolvedLanguage;
  const s = ov.series;
  const fill = (v: (number | null)[] | null | undefined) => v ?? ov.times.map(() => null);

  const usage = useMemo(
    () => [
      { label: t("overview.cpuMedian"), values: fill(s.cpu_median), color: "#2563eb" },
      { label: t("overview.cpuMax"), values: fill(s.cpu_max), color: "#93c5fd" },
      { label: t("overview.memoryMedian"), values: fill(s.memory_median), color: "#0d9488" },
      { label: t("overview.memoryMax"), values: fill(s.memory_max), color: "#5eead4" },
      { label: t("overview.diskMax"), values: fill(s.disk_max), color: "#d97706" },
    ],
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [ov, t],
  );
  const alertBars = useMemo(
    () =>
      (["critical", "warning", "info"] as const).map((sev) => ({
        label: t(`severity.${sev}`),
        values: fill(s[`alerts_${sev}`]),
        color: SEVERITY_COLORS[sev],
      })),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [ov, t],
  );
  const logBars = useMemo(
    () => [
      { label: t("logs.class.error"), values: fill(s.log_errors), color: LOG_COLORS.error },
      { label: t("logs.class.warning"), values: fill(s.log_warnings), color: LOG_COLORS.warning },
    ],
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [ov, t],
  );
  const openLogs = (from: number, to: number, level: string) =>
    navigate(`/logs?start=${new Date(from * 1000).toISOString()}&end=${new Date(to * 1000).toISOString()}&level=${level}`);

  return (
    <>
      <section className="card section">
        <div className="card-head">
          <h2>{t("overview.usageTitle")}</h2>
          <span className="muted small">{t("overview.usageHint")}</span>
        </div>
        <div className="stat-row">
          <StatBlock label={t("overview.cpu")} st={ov.now.cpu} />
          <StatBlock label={t("overview.memory")} st={ov.now.memory} />
          <StatBlock label={t("overview.disk")} st={ov.now.disk} />
        </div>
        <Chart times={ov.times} series={usage} unit="%" yMax={100} height={220} syncKey="overview" />
      </section>

      <div className="grid-2 section">
        <section className="card">
          <div className="card-head">
            <h2>{t("overview.alertsTitle")}</h2>
            <span className="muted small">{t("overview.total", { count: ov.counts.alertsFired })}</span>
          </div>
          <Chart times={ov.times} series={alertBars} unit="count" bars height={170} syncKey="overview" />
        </section>
        <section className="card">
          <div className="card-head">
            <h2>{t("overview.logsTitle")}</h2>
            <a className="small" href={`#/logs?range=${range}&level=error&level=warning`}>
              {t("overview.openLogs")}
            </a>
          </div>
          <Chart
            times={ov.times}
            series={logBars}
            unit="count"
            bars
            height={170}
            syncKey="overview"
            onSelect={(from, to) => openLogs(from, to, "error")}
          />
        </section>
      </div>

      <div className="grid-2 section">
        <section className="card">
          <h2>{t("overview.topTitle")}</h2>
          <div className="top-grid">
            <TopList title={t("overview.cpu")} entries={ov.top.cpu} hosts={hosts} />
            <TopList title={t("overview.memory")} entries={ov.top.memory} hosts={hosts} />
            <TopList title={t("overview.disk")} entries={ov.top.disk} hosts={hosts} />
          </div>
        </section>
        <section className="card">
          <h2>{t("overview.forecastTitle")}</h2>
          {ov.forecast.length === 0 ? (
            <Empty>{t("overview.forecastEmpty")}</Empty>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>{t("hosts.col.host")}</th>
                    <th>{t("overview.volume")}</th>
                    <th>{t("overview.used")}</th>
                    <th>{t("overview.fullIn")}</th>
                  </tr>
                </thead>
                <tbody>
                  {ov.forecast.map((f) => {
                    const href = hostLink(hosts, f.tenant, f.host);
                    return (
                      <tr key={f.tenant + f.host + f.mount}>
                        <td className="strong">{href ? <a href={href}>{f.host}</a> : f.host}</td>
                        <td>{f.mount}</td>
                        <td>
                          <UsageBar value={f.usedPct} />
                        </td>
                        <td className={`num ${f.daysLeft < 7 ? "error" : ""}`}>{t("overview.days", { count: Math.max(0, Math.round(f.daysLeft)) })}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
          <p className="muted small">{t("overview.forecastHint")}</p>
        </section>
      </div>
    </>
  );

  function StatBlock({ label, st }: { label: string; st: Stats }) {
    return (
      <div className="stat">
        <div className="stat-label">{label}</div>
        <div className="stat-main">
          <span className={`stat-value num tone-${usageTone(st.median)}`}>{formatValue(lang, st.median, "%")}</span>
          <span className="muted small">{t("overview.median")}</span>
        </div>
        <div className="muted small num">
          {t("overview.avg")} {formatValue(lang, st.avg, "%")} · {t("overview.max")} {formatValue(lang, st.max, "%")} ·{" "}
          {t("overview.systemsCount", { count: st.count })}
        </div>
      </div>
    );
  }
}

function TopList({ title, entries, hosts }: { title: string; entries: TopEntry[]; hosts?: Host[] }) {
  const { t } = useTranslation();
  return (
    <div>
      <h3 className="top-title">{title}</h3>
      {entries.length === 0 ? (
        <Empty>{t("overview.noData")}</Empty>
      ) : (
        <ol className="top-list">
          {entries.map((e) => {
            const href = hostLink(hosts, e.tenant, e.host);
            const name = e.host + (e.mount ? ` ${e.mount}` : "");
            return (
              <li key={e.tenant + e.host + (e.mount ?? "")}>
                <span className="top-name" title={`${e.tenant} / ${name}`}>
                  {href ? <a href={href}>{name}</a> : name}
                </span>
                <UsageBar value={e.value} />
              </li>
            );
          })}
        </ol>
      )}
    </div>
  );
}
