// SPDX-License-Identifier: AGPL-3.0-only
import { useCallback, useMemo } from "react";
import { useTranslation } from "react-i18next";
import { api, tr, type HostDetail as Detail, type HostExtension, type RedisRow } from "../api";
import { describeAlert } from "../alertText";
import { Chart } from "../components/Chart";
import { DiscoveryCard } from "../components/Discovery";
import { ServicesTable } from "../components/Services";
import { MaintenanceBanner, useMaintenance } from "../components/Maintenance";
import { Empty, RangePicker, RANGES, UsageBar, useStoredState, type Range } from "../components/widgets";
import { extChartUnit, formatDuration, formatExtValue, formatValue, type Unit } from "../format";
import { navigate } from "../router";
import { formatDateTime, useErrorText } from "../ui";
import { usePoll } from "../usePoll";
import { DependencyLine } from "../components/Dependency";
import { SeverityBadge } from "./Alerts";
import { LogExplorer } from "./Logs";
import { HostFirmwareCard } from "./Firmware";
import { HostImagesCard, HostSecurityCard } from "./Security";
import { WebServerView, WebSummaryCard } from "./WebServer";

const POLL_MS = 30_000;

export function HostDetailPage({ id, tab, isAdmin, canIgnore }: { id: number; tab: string; isAdmin?: boolean; canIgnore?: boolean }) {
  const { t, i18n } = useTranslation();
  const errorText = useErrorText();
  const [range, setRange] = useStoredState<Range>("host.range", "24h", RANGES);
  const fetchDetail = useCallback(() => api.hostDetail(id, range), [id, range]);
  const detail = usePoll(fetchDetail, POLL_MS);
  const maintenance = useMaintenance();
  const d = detail.data?.host.id === id ? detail.data : undefined;

  if (!d) {
    return (
      <section className="card">
        <a href="#/" className="small">
          ← {t("detail.back")}
        </a>
        {detail.error ? <p className="error">{errorText(detail.error)}</p> : <p className="muted">{t("common.loading")}</p>}
      </section>
    );
  }
  const h = d.host;
  const base = `/hosts/${id}`;

  return (
    <>
      <div className="detail-head">
        <div>
          <a href="#/" className="small">
            ← {t("detail.back")}
          </a>
          <h1 className="detail-title">
            <span className={`badge ${h.online ? "badge-up" : "badge-down"}`}>{h.online ? t("hosts.online") : t("hosts.offline")}</span>{" "}
            {h.maintenance && <span className="badge badge-maint">{t("maintenance.short")}</span>} {h.host}
          </h1>
          <div className="muted small">
            {[h.tenant, h.site, t(`hosts.os.${h.os}`, { defaultValue: h.os })].filter(Boolean).join(" · ")} ·{" "}
            {t("detail.lastSeen", { time: formatDateTime(i18n.resolvedLanguage, h.lastSeen) })}
          </div>
          <DependencyLine hostId={h.id} tenant={h.tenant} isAdmin={isAdmin} />
        </div>
        <div className="row">
          <div className="segmented" role="tablist">
            {(d.webserver || tab === "web" ? (["overview", "web", "logs"] as const) : (["overview", "logs"] as const)).map((k) => (
              <button
                key={k}
                type="button"
                role="tab"
                aria-selected={tab === k}
                className={tab === k ? "active" : ""}
                onClick={() => navigate(k === "overview" ? base : `${base}/${k}`)}
              >
                {t(`detail.tab.${k}`)}
              </button>
            ))}
          </div>
          {tab !== "logs" && <RangePicker value={range} onChange={setRange} />}
        </div>
      </div>
      {h.maintenance && <MaintenanceBanner windows={maintenance.data?.windows} target={h} />}
      {isAdmin && tab === "overview" && <DiscoveryCard host={{ tenant: h.tenant, host: h.host }} />}

      {tab === "logs" ? (
        <LogExplorer fixed={{ tenant: h.tenant, host: h.host }} params={new URLSearchParams()} />
      ) : tab === "web" ? (
        <WebServerView hostId={h.id} tenant={h.tenant} host={h.host} range={range} />
      ) : (
        <Overview d={d} canIgnore={!!canIgnore} />
      )}
    </>
  );
}

function Overview({ d, canIgnore }: { d: Detail; canIgnore: boolean }) {
  const { t, i18n } = useTranslation();
  const lang = i18n.resolvedLanguage;
  const f = d.facts;
  const charts = useMemo(
    () =>
      [
        ...d.charts
          .filter((c) => c.series.length > 0)
          .map((c) => ({
            id: c.id,
            title: t(`detail.chart.${c.id}`),
            unit: c.unit as Unit,
            series: c.series.map((s) => ({ label: t(`detail.series.${s.name}`, { defaultValue: s.name }), values: s.values })),
          })),
        ...(d.extension?.charts ?? []).map((c) => ({
          id: "ext-" + c.id,
          title: tr(c.title, i18n.resolvedLanguage),
          unit: extChartUnit(c.unit),
          series: c.series.map((s, i) => ({ label: tr(s.name, i18n.resolvedLanguage) || `#${i + 1}`, values: s.values })),
        })),
      ],
    [d, t, i18n.resolvedLanguage],
  );
  const network = d.host.os === "network";

  return (
    <>
      {d.extension && <ExtensionStatus x={d.extension} />}
      <div className="facts">
        {(!d.extension || f.os) && <Fact label={t("detail.os")} value={f.os} />}
        {f.kernel && <Fact label={t("detail.kernel")} value={f.arch ? `${f.kernel} (${f.arch})` : f.kernel} />}
        {(!d.extension || f.uptimeSeconds !== undefined) && (
          <Fact label={t("detail.uptime")} value={f.uptimeSeconds !== undefined ? formatDuration(f.uptimeSeconds) : undefined} />
        )}
        {d.extension?.facts.map((x, i) => (
          <Fact key={i} label={tr(x.label, lang)} value={formatExtValue(lang, x.value, x.unit)} />
        ))}
        {!network && !d.extension && <Fact label={t("detail.cores")} value={f.cpuCores} />}
        {!network && !d.extension && <Fact label={t("detail.memory")} value={f.memoryBytes !== undefined ? formatValue(lang, f.memoryBytes, "bytes") : undefined} />}
        {f.load1 !== undefined && <Fact label={t("detail.load")} value={f.load1.toFixed(2)} />}
      </div>

      {d.webSummary && <WebSummaryCard hostId={d.host.id} summary={d.webSummary} range={d.range as Range} />}

      {d.alerts.length > 0 && (
        <section className="card section">
          <h2>{t("detail.alerts")}</h2>
          <ul className="plain-list">
            {d.alerts.map((a) => (
              <li key={a.id}>
                <SeverityBadge alert={a} /> {describeAlert(t, a)}{" "}
                <span className="muted small">· {formatDateTime(lang, a.startedAt)}</span>
              </li>
            ))}
          </ul>
        </section>
      )}

      {charts.length === 0 ? (
        <section className="card section">
          <Empty>{t("detail.noMetrics")}</Empty>
        </section>
      ) : (
        <div className="chart-grid section">
          {charts.map((c) => (
            <section className="card" key={c.id}>
              <h2>{c.title}</h2>
              <Chart times={d.times} series={c.series} unit={c.unit} yMax={c.unit === "%" ? 100 : undefined} syncKey={`host-${d.host.id}`} />
            </section>
          ))}
        </div>
      )}

      <div className="grid-2 section">
        {d.disks.length > 0 && (
          <section className="card">
            <h2>{t("detail.disks")}</h2>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>{t("overview.volume")}</th>
                    <th>{t("overview.used")}</th>
                    <th>{t("detail.free")}</th>
                    <th>{t("detail.size")}</th>
                    <th>{t("overview.fullIn")}</th>
                  </tr>
                </thead>
                <tbody>
                  {d.disks.map((x) => (
                    <tr key={x.mount}>
                      <td className="strong">{x.mount}</td>
                      <td>
                        <UsageBar value={x.usedPct} />
                      </td>
                      <td className="num">{formatValue(lang, x.freeBytes, "bytes")}</td>
                      <td className="num">{formatValue(lang, x.sizeBytes, "bytes")}</td>
                      <td className={`num ${x.daysLeft !== null && x.daysLeft < 7 ? "error" : ""}`}>
                        {x.daysLeft === null || x.daysLeft > 365 ? "–" : t("overview.days", { count: Math.round(x.daysLeft) })}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {!network && !d.extension && (
          <section className="card">
            <h2>{t("detail.services")}</h2>
            {!d.services.supported ? (
              <Empty>{t("detail.servicesUnsupported")}</Empty>
            ) : (
              <ServicesTable hostId={d.host.id} canIgnore={canIgnore} compact />
            )}
            {d.databases.length > 0 && (
              <div className="subsection">
                <h3>{t("detail.databases")}</h3>
                <ul className="plain-list">
                  {d.databases.map((db) => (
                    <li key={db.type + db.instance}>
                      <span className={`badge ${db.up ? "badge-up" : "badge-down"}`}>{db.up ? t("detail.dbUp") : t("detail.dbDown")}</span>{" "}
                      <span className="strong">{t(`detail.dbType.${db.type}`, { defaultValue: db.type })}</span>{" "}
                      <span className="muted small">{db.instance}</span>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </section>
        )}
      </div>

      {(d.redis ?? []).length > 0 && <RedisCard rows={d.redis ?? []} />}

      {(d.containers ?? []).length > 0 && (
        <section className="card section">
          <h2>{t("detail.containers")}</h2>
          <p className="small">
            {t("detail.containersSummary", { running: d.containers.filter((c) => c.running).length, total: d.containers.length })}
          </p>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t("hosts.col.status")}</th>
                  <th>{t("detail.container")}</th>
                  <th>{t("detail.image")}</th>
                  <th>{t("detail.composeProject")}</th>
                  <th>{t("detail.containerCpu")}</th>
                  <th>{t("detail.containerMemory")}</th>
                  <th>{t("detail.containerSince")}</th>
                </tr>
              </thead>
              <tbody>
                {d.containers.map((c) => (
                  <tr key={c.name} className={c.running ? "" : "row-muted"}>
                    <td>
                      <span className={`badge ${c.running ? "badge-up" : "badge-down"}`}>
                        {c.running ? t("detail.containerRunning") : t("detail.containerGone")}
                      </span>
                    </td>
                    <td className="strong">{c.name}</td>
                    <td className="muted small">{c.image || "–"}</td>
                    <td>{c.project ? `${c.project}${c.service ? " / " + c.service : ""}` : "–"}</td>
                    <td className="num">{c.cpuPct === null ? "–" : formatValue(lang, c.cpuPct, "%")}</td>
                    <td className="num">
                      {c.memoryBytes === null ? "–" : formatValue(lang, c.memoryBytes, "bytes")}
                      {c.memoryLimitBytes !== null && <span className="muted small"> / {formatValue(lang, c.memoryLimitBytes, "bytes")}</span>}
                    </td>
                    <td className="num">
                      {c.running
                        ? formatDuration(c.startedAt === null ? null : Date.now() / 1000 - c.startedAt)
                        : t("detail.containerLastSeen", { time: formatDateTime(lang, c.lastSeen === null ? null : new Date(c.lastSeen * 1000).toISOString()) })}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {!network && <HostSecurityCard hostId={d.host.id} host={d.host.host} />}
      {!network && <HostImagesCard hostId={d.host.id} />}
      <HostFirmwareCard hostId={d.host.id} />

      {d.interfaces.length > 0 && (
        <section className="card section">
          <h2>{t("detail.interfaces")}</h2>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t("hosts.col.status")}</th>
                  <th>{t("detail.interface")}</th>
                  <th>{t("detail.alias")}</th>
                  <th>{t("detail.in")}</th>
                  <th>{t("detail.out")}</th>
                  <th>{t("detail.speed")}</th>
                </tr>
              </thead>
              <tbody>
                {d.interfaces.map((i) => (
                  <tr key={i.name} className={i.up === false ? "row-muted" : ""}>
                    <td>
                      {i.up === null ? "–" : <span className={`badge ${i.up ? "badge-up" : "badge-down"}`}>{i.up ? t("detail.ifUp") : t("detail.ifDown")}</span>}
                    </td>
                    <td className="strong">{i.name}</td>
                    <td>{i.alias || "–"}</td>
                    <td className="num">{formatValue(lang, i.inBps, "bps")}</td>
                    <td className="num">{formatValue(lang, i.outBps, "bps")}</td>
                    <td className="num">{i.speedBps ? formatValue(lang, i.speedBps, "bps") : "–"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </>
  );
}

/** Redis instances of the system: state, memory against maxmemory, clients, keys, evictions, replication, persistence. */
function RedisCard({ rows }: { rows: RedisRow[] }) {
  const { t, i18n } = useTranslation();
  const lang = i18n.resolvedLanguage;
  const num = (v: number | null) => formatValue(lang, v, "count");
  return (
    <section className="card section">
      <h2>{t("detail.redis.title")}</h2>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>{t("hosts.col.status")}</th>
              <th>{t("detail.redis.instance")}</th>
              <th>{t("detail.redis.memory")}</th>
              <th>{t("detail.redis.clients")}</th>
              <th>{t("detail.redis.keys")}</th>
              <th>{t("detail.redis.evicted")}</th>
              <th>{t("detail.redis.replication")}</th>
              <th>{t("detail.redis.persistence")}</th>
              <th>{t("detail.uptime")}</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => {
              const pct = r.memoryBytes !== null && r.maxMemoryBytes ? (100 * r.memoryBytes) / r.maxMemoryBytes : null;
              return (
                <tr key={r.instance} className={r.up ? "" : "row-muted"}>
                  <td>
                    <span className={`badge ${r.up ? "badge-up" : "badge-down"}`}>{r.up ? t("detail.dbUp") : t("detail.dbDown")}</span>
                  </td>
                  <td>
                    <span className="strong">{r.instance}</span>
                    {r.version && <span className="muted small"> · {r.version}</span>}
                  </td>
                  <td>
                    {pct !== null ? <UsageBar value={pct} /> : null}
                    <span className="small">
                      {formatValue(lang, r.memoryBytes, "bytes")}
                      {r.up && (
                        <span className="muted">
                          {" / "}
                          {r.maxMemoryBytes ? formatValue(lang, r.maxMemoryBytes, "bytes") : t("detail.redis.noLimit")}
                          {r.policy ? ` · ${r.policy}` : ""}
                        </span>
                      )}
                    </span>
                  </td>
                  <td className="num">{num(r.clients)}</td>
                  <td className="num">{num(r.up && r.keys === null ? 0 : r.keys)}</td>
                  <td className={`num ${r.evictedPerSec ? "error" : ""}`}>{formatValue(lang, r.evictedPerSec, "rps")}</td>
                  <td>
                    {!r.role
                      ? "–"
                      : r.role === "master"
                        ? t("detail.redis.primary", { count: r.replicas ?? 0 })
                        : t("detail.redis.replica")}
                  </td>
                  <td>
                    {r.persistenceOk === null ? (
                      "–"
                    ) : (
                      <span className={`badge ${r.persistenceOk ? "badge-up" : "badge-down"}`}>
                        {r.persistenceOk ? t("detail.redis.persistOk") : t("detail.redis.persistFailed")}
                      </span>
                    )}
                  </td>
                  <td className="num">{formatDuration(r.uptimeSeconds)}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function Fact({ label, value }: { label: string; value: string | number | undefined }) {
  return (
    <div className="fact">
      <div className="fact-label">{label}</div>
      <div className="fact-value">{value ?? "–"}</div>
    </div>
  );
}

function ExtensionStatus({ x }: { x: HostExtension }) {
  const { t, i18n } = useTranslation();
  return (
    <p className="small ext-status">
      {t("detail.viaExtension", { name: tr(x.name, i18n.resolvedLanguage) })} ·{" "}
      {x.lastRunAt ? t("detail.lastPoll", { time: formatDateTime(i18n.resolvedLanguage, x.lastRunAt) }) : t("checks.noData")}
      {x.lastError && <span className="error"> · {x.lastError}</span>}
    </p>
  );
}
