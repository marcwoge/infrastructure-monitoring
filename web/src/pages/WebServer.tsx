// SPDX-License-Identifier: AGPL-3.0-only
// Web server tab of a system: status of Apache/nginx and the reverse proxies (HAProxy, Traefik, Caddy), the servers
// behind the proxies and access statistics from the web servers' access logs.
import { useCallback, useMemo } from "react";
import { useTranslation } from "react-i18next";
import { api, type HostWeb, type WebSummary, type WebTopRow } from "../api";
import { Chart } from "../components/Chart";
import { Empty, Tile, type Range } from "../components/widgets";
import { formatDuration, formatValue, type Unit } from "../format";
import { useErrorText } from "../ui";
import { usePoll } from "../usePoll";

const POLL_MS = 60_000;

/** Colours of the status classes (green ok, blue redirect, amber client error, red server error). */
const CLASS_COLORS: Record<string, string> = { "1xx": "#7c3aed", "2xx": "#0d9488", "3xx": "#2563eb", "4xx": "#d97706", "5xx": "#dc2626" };
const CLASSES = ["2xx", "3xx", "4xx", "5xx", "1xx"];

/** Top lists in display order; "field" is the log field the list counts (for the link to the log explorer). */
const TOPS = [
  { key: "paths", field: "path" },
  { key: "notFound", field: "path", q: "status:404" },
  { key: "serverErrors", field: "path", q: "status:5*" },
  { key: "clients", field: "client_ip" },
  { key: "referers", field: "referer" },
  { key: "userAgents", field: "user_agent" },
  { key: "vhosts", field: "vhost" },
] as const;

export function WebServerView({ hostId, tenant, host, range }: { hostId: number; tenant: string; host: string; range: Range }) {
  const { t, i18n } = useTranslation();
  const lang = i18n.resolvedLanguage;
  const errorText = useErrorText();
  const fetchWeb = useCallback(() => api.hostWeb(hostId, range), [hostId, range]);
  const web = usePoll(fetchWeb, POLL_MS);
  const w = web.data?.range === range ? web.data : undefined;

  const charts = useMemo(
    () =>
      (w?.charts ?? [])
        .filter((c) => c.series.length > 0)
        .map((c) => ({
          id: c.id,
          title: t(`web.chart.${c.id}`),
          unit: c.unit as Unit,
          series: c.series.map((s) => ({ label: t(`web.series.${s.name}`, { defaultValue: s.name }), values: s.values })),
        })),
    [w, t],
  );

  if (!w) return web.error ? <p className="error">{errorText(web.error)}</p> : <p className="muted">{t("common.loading")}</p>;

  const a = w.access;
  const share = (n: number) => (a.total > 0 ? (100 * n) / a.total : null);
  const errPct = share(a.classes["5xx"] ?? 0);
  const clientErrPct = share(a.classes["4xx"] ?? 0);
  const logsLink = (q: string) => {
    const p = new URLSearchParams({ tenant, host, range, q });
    return `#/logs?${p.toString()}`;
  };
  const requestSeries = CLASSES.filter((c) => (a.classes[c] ?? 0) > 0).map((c) => ({ label: c, values: a.requests[c] ?? [], color: CLASS_COLORS[c] }));

  return (
    <>
      <section className="card section">
        <h2>{t("web.status")}</h2>
        {w.servers.length === 0 ? (
          <Empty>{t("web.noStatus")}</Empty>
        ) : (
          <ul className="plain-list">
            {w.servers.map((s) => (
              <li key={s.type + s.instance}>
                <span className={`badge ${s.up ? "badge-up" : "badge-down"}`}>{s.up ? t("web.up") : t("web.down")}</span>{" "}
                <span className="strong">{t(`web.type.${s.type}`)}</span> <span className="muted small">{s.instance}</span>
                {s.version && <span className="small"> · {s.version}</span>}
                {s.mpm && <span className="small"> · MPM {s.mpm}</span>}
                {s.uptimeSeconds !== null && <span className="small"> · {t("web.uptime", { time: formatDuration(s.uptimeSeconds) })}</span>}
                {!s.up && <div className="muted small">{t(`web.downHint.${s.type}`)}</div>}
              </li>
            ))}
          </ul>
        )}
      </section>

      {(w.backends ?? []).length > 0 && <ProxyBackends rows={w.backends} />}

      {charts.length > 0 && (
        <div className="chart-grid section">
          {charts.map((c) => (
            <section className="card" key={c.id}>
              <h2>{c.title}</h2>
              <Chart times={w.times} series={c.series} unit={c.unit} syncKey={`web-${hostId}`} />
            </section>
          ))}
        </div>
      )}

      {!(proxyOnly(w.servers) && a.total === 0) && (
      <section className="card section">
        <h2>{t("web.access")}</h2>
        {a.errors && Object.keys(a.errors).length > 0 && <p className="error small">{t("web.queryFailed", { message: Object.values(a.errors)[0] })}</p>}
        {a.total === 0 ? (
          <Empty>{t("web.noAccess")}</Empty>
        ) : (
          <>
            <div className="tiles web-tiles">
              <Tile label={t("web.requests")} value={formatValue(lang, a.total, "count")} sub={t("web.perSecond", { value: formatValue(lang, a.total / rangeSeconds(range), "rps") })} tone="neutral" />
              <Tile
                label={t("web.serverErrors")}
                value={formatValue(lang, errPct, "%")}
                sub={t("web.ofRequests", { count: a.classes["5xx"] ?? 0 })}
                tone={errPct === null ? "neutral" : errPct >= 10 ? "bad" : errPct >= 1 ? "warn" : "ok"}
              />
              <Tile label={t("web.clientErrors")} value={formatValue(lang, clientErrPct, "%")} sub={t("web.ofRequests", { count: a.classes["4xx"] ?? 0 })} tone="neutral" />
              <Tile label={t("web.sent")} value={formatValue(lang, a.sentBytes, "bytes")} tone="neutral" />
              <Tile label={t("web.clients")} value={formatValue(lang, a.clients, "count")} sub={t("web.clientsHint")} tone="neutral" />
            </div>
            <div className="chart-grid">
              <section>
                <h3>{t("web.requestsOverTime")}</h3>
                <Chart times={a.times} series={requestSeries} unit="count" bars />
              </section>
              <section>
                <h3>{t("web.bytesOverTime")}</h3>
                <Chart times={a.times} series={[{ label: t("web.sent"), values: a.bytes }]} unit="bytes" bars />
              </section>
            </div>
          </>
        )}
      </section>
      )}

      {a.total > 0 && (
        <div className="grid-2 section">
          <section className="card">
            <h2>{t("web.statusCodes")}</h2>
            <div className="status-classes">
              {CLASSES.filter((c) => (a.classes[c] ?? 0) > 0).map((c) => (
                <div key={c} className="status-class">
                  <span className="status-dot" style={{ background: CLASS_COLORS[c] }} />
                  <span className="strong">{c}</span>
                  <span className="muted small">{t(`web.class.${c}`)}</span>
                  <span className="spacer" />
                  <span className="num">{formatValue(lang, a.classes[c], "count")}</span>
                  <span className="num muted small">{formatValue(lang, share(a.classes[c]), "%")}</span>
                </div>
              ))}
            </div>
            <TopTable rows={a.statuses} total={a.total} label={t("web.code")} link={(v) => logsLink(`status:${v}`)} />
          </section>
          {TOPS.map((tp) => {
            const rows = a.top[tp.key] ?? [];
            if (rows.length === 0 && (tp.key === "vhosts" || tp.key === "referers")) return null;
            return (
              <section className="card" key={tp.key}>
                <h2>{t(`web.top.${tp.key}`)}</h2>
                {tp.key === "clients" && <p className="muted small">{t("web.clientsPrivacy")}</p>}
                {rows.length === 0 ? (
                  <Empty>{t("web.none")}</Empty>
                ) : (
                  <TopTable
                    rows={rows}
                    total={a.total}
                    label={t(`web.col.${tp.field}`)}
                    bytes
                    link={(v) => logsLink([("q" in tp ? tp.q : ""), `${tp.field}:${JSON.stringify(v)}`].filter(Boolean).join(" "))}
                  />
                )}
              </section>
            );
          })}
        </div>
      )}
    </>
  );
}

function TopTable({ rows, total, label, bytes, link }: { rows: WebTopRow[]; total: number; label: string; bytes?: boolean; link: (v: string) => string }) {
  const { t, i18n } = useTranslation();
  const lang = i18n.resolvedLanguage;
  const max = Math.max(...rows.map((r) => r.hits), 1);
  return (
    <div className="table-wrap">
      <table className="top-table">
        <thead>
          <tr>
            <th>{label}</th>
            <th className="num">{t("web.hits")}</th>
            <th className="num">{t("web.share")}</th>
            {bytes && <th className="num">{t("web.bytes")}</th>}
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.value}>
              <td className="top-value">
                <div className="top-bar" style={{ width: `${(100 * r.hits) / max}%` }} />
                <a href={link(r.value)} title={t("web.showLogs")}>
                  {r.value || t("logs.empty")}
                </a>
              </td>
              <td className="num">{formatValue(lang, r.hits, "count")}</td>
              <td className="num muted">{formatValue(lang, total > 0 ? (100 * r.hits) / total : null, "%")}</td>
              {bytes && <td className="num">{formatValue(lang, r.bytes, "bytes")}</td>}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

const PROXY_TYPES = ["haproxy", "traefik", "caddy"];

/** The system has only reverse proxy modules (no access logs to evaluate). */
function proxyOnly(servers: HostWeb["servers"]): boolean {
  return servers.length > 0 && servers.every((s) => PROXY_TYPES.includes(s.type));
}

const STATE_BADGE: Record<string, string> = { up: "badge-up", down: "badge-down", maint: "badge-off", drain: "badge-warn", nolb: "badge-warn" };

/** Servers behind the reverse proxies: HAProxy servers per backend, Traefik servers per service, Caddy upstreams. */
function ProxyBackends({ rows }: { rows: HostWeb["backends"] }) {
  const { t } = useTranslation();
  const down = rows.filter((r) => r.state === "down").length;
  return (
    <section className="card section">
      <h2>{t("web.backends.title")}</h2>
      <p className="muted small">{down > 0 ? t("web.backends.down", { count: down, total: rows.length }) : t("web.backends.allUp", { count: rows.length })}</p>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>{t("web.backends.state")}</th>
              <th>{t("web.backends.proxy")}</th>
              <th>{t("web.backends.backend")}</th>
              <th>{t("web.backends.server")}</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={[r.type, r.instance, r.backend ?? "", r.server].join("|")}>
                <td>
                  <span className={`badge ${STATE_BADGE[r.state] ?? "badge-off"}`}>{t(`web.backends.states.${r.state}`, { defaultValue: r.state })}</span>
                </td>
                <td>
                  {t(`web.type.${r.type}`)} <span className="muted small">{r.instance}</span>
                </td>
                <td>{r.backend || "–"}</td>
                <td className="wrap">{r.server}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function rangeSeconds(r: Range): number {
  const n = parseInt(r, 10);
  return n * (r.endsWith("d") ? 86400 : 3600);
}

/** Web server card on the overview of a system: state and the key figures of the range, linking to the full view. */
export function WebSummaryCard({ hostId, summary: w, range }: { hostId: number; summary: WebSummary; range: Range }) {
  const { t, i18n } = useTranslation();
  const lang = i18n.resolvedLanguage;
  const pct = (n: number) => (w.requests > 0 ? (100 * n) / w.requests : null);
  const errPct = pct(w.errors5xx);
  const px = w.proxy;
  const pxErrPct = px && px.requests > 0 ? (100 * px.errors5xx) / px.requests : null;
  return (
    <section className="card section">
      <div className="card-head">
        <h2>{t("web.summary")}</h2>
        <a className="btn btn-small" href={`#/hosts/${hostId}/web`}>
          {t("web.details")}
        </a>
      </div>
      {w.servers.length > 0 && (
        <p className="small">
          {w.servers.map((s, i) => (
            <span key={s.type + s.instance}>
              {i > 0 && " · "}
              <span className={`badge ${s.up ? "badge-up" : "badge-down"}`}>{s.up ? t("web.up") : t("web.down")}</span>{" "}
              <span className="strong">{t(`web.type.${s.type}`)}</span>
              {s.version && ` ${s.version}`}
              {s.uptimeSeconds !== null && <span className="muted"> · {t("web.uptime", { time: formatDuration(s.uptimeSeconds) })}</span>}
            </span>
          ))}
        </p>
      )}
      {px && (
        <div className="tiles web-tiles">
          <Tile
            label={t("web.proxyRequests")}
            value={formatValue(lang, px.requests, "count")}
            sub={t("web.perSecond", { value: formatValue(lang, px.requests / rangeSeconds(range), "rps") })}
            tone="neutral"
          />
          <Tile
            label={t("web.serverErrors")}
            value={formatValue(lang, pxErrPct, "%")}
            sub={t("web.ofRequests", { count: px.errors5xx })}
            tone={pxErrPct === null ? "neutral" : pxErrPct >= 10 ? "bad" : pxErrPct >= 1 ? "warn" : "ok"}
          />
          <Tile label={t("web.proxyConnections")} value={formatValue(lang, px.connections, "count")} tone="neutral" />
          <Tile
            label={t("web.backends.title")}
            value={px.servers > 0 ? `${px.servers - px.serversDown} / ${px.servers}` : "–"}
            sub={px.backendsDown.length > 0 ? t("web.backends.backendsDown", { names: px.backendsDown.join(", ") }) : t("web.backends.serversUp")}
            tone={px.backendsDown.length > 0 ? "bad" : px.serversDown > 0 ? "warn" : px.servers > 0 ? "ok" : "neutral"}
          />
        </div>
      )}
      {w.requests === 0 ? (
        !px && <p className="muted small">{t("web.noAccess")}</p>
      ) : (
        <div className="tiles web-tiles">
          <Tile label={t("web.requests")} value={formatValue(lang, w.requests, "count")} sub={t("web.perSecond", { value: formatValue(lang, w.requests / rangeSeconds(range), "rps") })} tone="neutral" />
          <Tile
            label={t("web.serverErrors")}
            value={formatValue(lang, errPct, "%")}
            sub={t("web.ofRequests", { count: w.errors5xx })}
            tone={errPct === null ? "neutral" : errPct >= 10 ? "bad" : errPct >= 1 ? "warn" : "ok"}
          />
          <Tile label={t("web.clientErrors")} value={formatValue(lang, pct(w.errors4xx), "%")} sub={t("web.ofRequests", { count: w.errors4xx })} tone="neutral" />
          <Tile label={t("web.clients")} value={formatValue(lang, w.clients, "count")} sub={t("web.clientsHint")} tone="neutral" />
        </div>
      )}
    </section>
  );
}
