// SPDX-License-Identifier: AGPL-3.0-only
import { createContext, useCallback, useContext, useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, reportPdfURL, type AvailabilityReport, type ReportObject, type ReportPeriod, type ReportResponse } from "../api";
import { Empty, Tile, useStoredState } from "../components/widgets";
import { formatDateTime, useErrorText } from "../ui";

const PRESETS = ["last-month", "this-month", "custom"] as const;
type Preset = (typeof PRESETS)[number];

/** Percent with three decimals, cut off (99.9996 % is not shown as 100 %). */
export function formatAvailability(lang: string | undefined, v: number | null): string {
  if (v === null) return "–";
  const cut = Math.floor(v * 1000) / 1000;
  return new Intl.NumberFormat(lang, { minimumFractionDigits: 3, maximumFractionDigits: 3 }).format(cut) + " %";
}

/** Seconds as "2 d 3 h", "4 h 12 min" or "7 min". */
export function useDuration() {
  const { t } = useTranslation();
  return (sec: number): string => {
    if (sec <= 0) return t("reports.dur.min", { count: 0 });
    if (sec < 60) return t("reports.dur.lessMin");
    const m = Math.floor(sec / 60);
    const d = Math.floor(m / 1440);
    const h = Math.floor((m % 1440) / 60);
    const mi = m % 60;
    const parts = [];
    if (d) parts.push(t("reports.dur.d", { count: d }));
    if (h) parts.push(t("reports.dur.h", { count: h }));
    if (mi && !d) parts.push(t("reports.dur.min", { count: mi }));
    return parts.join(" ");
  };
}

function isoDate(d: Date) {
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
}

// Period bounds are midnight in the report's time zone; formatting them in the browser's zone would show the
// day before (e.g. 30.09. for October seen from UTC).
function periodDate(lang: string | undefined, timeZone: string): Intl.DateTimeFormat {
  try {
    return new Intl.DateTimeFormat(lang, { dateStyle: "medium", timeZone });
  } catch {
    return new Intl.DateTimeFormat(lang, { dateStyle: "medium" });
  }
}

/** Whether systems link to their detail page (not for customers, who have none). */
const HostLinks = createContext(true);

/** linkHosts: link systems to their detail page (not for customers, who have none). */
export function ReportsPage({ linkHosts = true }: { linkHosts?: boolean }) {
  const { t, i18n } = useTranslation();
  const errorText = useErrorText();
  const lang = i18n.resolvedLanguage;
  const [preset, setPreset] = useStoredState<Preset>("reports.period", "last-month", PRESETS);
  const [tenant, setTenant] = useStoredState<string>("reports.tenant", "");
  const today = new Date();
  const [from, setFrom] = useState(isoDate(new Date(today.getFullYear(), today.getMonth(), 1)));
  const [to, setTo] = useState(isoDate(today));
  const [data, setData] = useState<ReportResponse>();
  const [error, setError] = useState<unknown>();
  const [loading, setLoading] = useState(false);

  const params: ReportPeriod = { period: preset, tenant: tenant || undefined, ...(preset === "custom" ? { from, to } : {}) };
  const key = JSON.stringify(params);
  const load = useCallback(() => {
    setLoading(true);
    setError(undefined);
    api
      .availabilityReport(JSON.parse(key) as ReportPeriod)
      .then(setData, (e: unknown) => {
        setError(e);
        // a remembered tenant that is no longer visible: fall back to all
        if (tenant) setTenant("");
      })
      .finally(() => setLoading(false));
  }, [key]);
  useEffect(load, [load]);

  return (
    <div className="reports">
      <div className="toolbar toolbar-wrap no-print">
        <h1 className="page-title">{t("reports.title")}</h1>
        <span className="toolbar-spacer" />
        {data && data.tenants.length > 1 && (
          <select aria-label={t("reports.tenant")} value={tenant} onChange={(e) => setTenant(e.target.value)}>
            <option value="">{t("reports.allTenants")}</option>
            {data.tenants.map((tn) => (
              <option key={tn.slug} value={tn.slug}>
                {tn.name}
              </option>
            ))}
          </select>
        )}
        <div className="segmented" role="group" aria-label={t("reports.period")}>
          {PRESETS.map((p) => (
            <button key={p} type="button" className={p === preset ? "active" : ""} aria-pressed={p === preset} onClick={() => setPreset(p)}>
              {t(`reports.presets.${p}`)}
            </button>
          ))}
        </div>
        {preset === "custom" && (
          <span className="date-range">
            <input type="date" aria-label={t("reports.from")} value={from} max={to} onChange={(e) => e.target.value && setFrom(e.target.value)} />
            <span className="muted">–</span>
            <input type="date" aria-label={t("reports.to")} value={to} min={from} onChange={(e) => e.target.value && setTo(e.target.value)} />
          </span>
        )}
        <a className="btn" href={reportPdfURL(params, lang === "de" ? "de" : "en")} download>
          {t("reports.pdf")}
        </a>
        <button type="button" className="btn" onClick={() => window.print()}>
          {t("reports.print")}
        </button>
      </div>
      {error !== undefined && <div className="banner-error">{errorText(error)}</div>}
      {!data ? (
        <p className="muted">{t("common.loading")}</p>
      ) : (
        <>
          <p className={`muted small${loading ? " loading" : ""}`}>
            {t("reports.periodLine", {
              from: periodDate(lang, data.timezone).format(new Date(data.from)),
              to: periodDate(lang, data.timezone).format(new Date(new Date(data.to).getTime() - 1000)),
              tz: data.timezone,
            })}
          </p>
          {data.reports.length === 0 && <Empty>{t("reports.noTenants")}</Empty>}
          <HostLinks.Provider value={linkHosts}>
            {data.reports.map((r) => (
              <TenantReport key={r.tenant} r={r} />
            ))}
          </HostLinks.Provider>
          <p className="muted small">{t("reports.method")}</p>
        </>
      )}
    </div>
  );
}

function slaTone(met: boolean | null): "ok" | "bad" | "neutral" {
  return met === null ? "neutral" : met ? "ok" : "bad";
}

function TenantReport({ r }: { r: AvailabilityReport }) {
  const { t, i18n } = useTranslation();
  const lang = i18n.resolvedLanguage;
  const dur = useDuration();
  const pct = (v: number) => new Intl.NumberFormat(lang, { maximumFractionDigits: 3 }).format(v) + " %";
  return (
    <section className="report">
      <div className="report-head">
        <h2>{r.name}</h2>
        <SLABadge met={r.slaMet} />
      </div>
      <div className="tiles">
        <Tile
          label={t("reports.availability")}
          value={formatAvailability(lang, r.availability)}
          tone={slaTone(r.slaMet)}
          sub={t("reports.objectsMissed", { missed: r.summary.missed, count: r.summary.objects })}
        />
        <Tile label={t("reports.slaTarget")} value={pct(r.slaTarget)} tone="neutral" />
        <Tile label={t("reports.incidents")} value={r.summary.incidents} tone={r.summary.incidents ? "warn" : "ok"} />
        <Tile label={t("reports.downtime")} value={dur(r.summary.downtimeSec)} tone={r.summary.downtimeSec ? "warn" : "ok"} />
        <Tile label={t("reports.maintenance")} value={dur(r.summary.maintenanceSec)} tone="neutral" />
      </div>

      <section className="card section">
        <h2>{t("reports.daily")}</h2>
        <DailyChart days={r.days} target={r.slaTarget} />
      </section>

      <ObjectTable title={t("reports.systems")} list={r.systems} />
      <ObjectTable title={t("reports.devices")} list={r.devices} />
      <ObjectTable title={t("reports.checks")} list={r.checks} />
      {r.systems.length + r.devices.length + r.checks.length === 0 && (
        <section className="card section">
          <Empty>{t("reports.noObjects")}</Empty>
        </section>
      )}

      <section className="card section">
        <h2>{t("reports.incidents")}</h2>
        {r.incidents.length === 0 ? (
          <Empty>{t("reports.noIncidents")}</Empty>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t("reports.start")}</th>
                  <th>{t("reports.end")}</th>
                  <th>{t("reports.kind")}</th>
                  <th>{t("reports.object")}</th>
                  <th className="num">{t("reports.duration")}</th>
                  <th className="num">{t("reports.counted")}</th>
                </tr>
              </thead>
              <tbody>
                {r.incidents.map((i, n) => (
                  <tr key={n}>
                    <td className="nowrap">{formatDateTime(lang, i.start)}</td>
                    <td className="nowrap">{i.end ? formatDateTime(lang, i.end) : <span className="badge badge-down">{t("reports.ongoing")}</span>}</td>
                    <td>{t(`reports.kinds.${i.kind}`)}</td>
                    <td className="strong">{i.object}</td>
                    <td className="num">{dur(i.durationSec)}</td>
                    <td className="num">
                      {dur(i.downtimeSec)}
                      {i.maintenance && <span className="muted small"> ({t("reports.inMaintenance")})</span>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="card section">
        <h2>{t("reports.maintenance")}</h2>
        {r.maintenance.length === 0 ? (
          <Empty>{t("reports.noMaintenance")}</Empty>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t("reports.start")}</th>
                  <th>{t("reports.end")}</th>
                  <th className="num">{t("reports.duration")}</th>
                  <th>{t("reports.scope")}</th>
                  <th>{t("reports.reason")}</th>
                </tr>
              </thead>
              <tbody>
                {r.maintenance.map((m, n) => (
                  <tr key={n}>
                    <td className="nowrap">{formatDateTime(lang, m.start)}</td>
                    <td className="nowrap">{formatDateTime(lang, m.end)}</td>
                    <td className="num">{dur(m.durationSec)}</td>
                    <td>{m.scope || t("reports.wholeTenant")}</td>
                    <td className="wrap">{m.reason}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </section>
  );
}

function SLABadge({ met }: { met: boolean | null }) {
  const { t } = useTranslation();
  if (met === null) return <span className="badge badge-info">{t("reports.noData")}</span>;
  return <span className={`badge ${met ? "badge-up" : "badge-down"}`}>{met ? t("reports.met") : t("reports.missed")}</span>;
}

function ObjectTable({ title, list }: { title: string; list: ReportObject[] }) {
  const hostLinks = useContext(HostLinks);
  const { t, i18n } = useTranslation();
  const lang = i18n.resolvedLanguage;
  const dur = useDuration();
  if (list.length === 0) return null;
  return (
    <section className="card section">
      <h2>{title}</h2>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>{t("reports.name")}</th>
              <th>{t("reports.site")}</th>
              <th className="num">{t("reports.availability")}</th>
              <th className="num">{t("reports.downtime")}</th>
              <th className="num">{t("reports.maintenance")}</th>
              <th className="num">{t("reports.incidents")}</th>
              <th>{t("reports.sla")}</th>
            </tr>
          </thead>
          <tbody>
            {list.map((o) => (
              <tr key={o.kind + o.name}>
                <td className="strong">
                  {o.hostId && hostLinks ? <a href={`#/hosts/${o.hostId}`}>{o.name}</a> : o.name}
                  {o.detail && <span className="muted small"> {o.detail}</span>}
                </td>
                <td>{o.site || "–"}</td>
                <td className={`num ${o.slaMet === false ? "error" : ""}`}>{formatAvailability(lang, o.availability)}</td>
                <td className="num">{dur(o.downtimeSec)}</td>
                <td className="num" title={o.maintenanceDownSec ? t("reports.downInMaintenance", { d: dur(o.maintenanceDownSec) }) : undefined}>
                  {dur(o.maintenanceSec)}
                </td>
                <td className="num">{o.incidents}</td>
                <td>
                  <SLABadge met={o.slaMet} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

/** Bars per day; the scale starts a bit below the lowest value or the target, the target is a dashed line. */
function DailyChart({ days, target }: { days: AvailabilityReport["days"]; target: number }) {
  const { t, i18n } = useTranslation();
  const lang = i18n.resolvedLanguage;
  if (days.length === 0) return <Empty>{t("reports.noData")}</Empty>;
  let low = target;
  for (const d of days) if (d.availability !== null && d.availability < low) low = d.availability;
  low = Math.min(99, Math.max(0, Math.floor(low - (100 - low) * 0.5 - 0.5)));
  const W = 800;
  const H = 140;
  const left = 44;
  const bottom = 18;
  const bw = (W - left) / days.length;
  const y = (v: number) => (H - bottom) * (1 - (v - low) / (100 - low));
  const step = Math.ceil(days.length / 16);
  const dayLabel = (iso: string) => new Intl.DateTimeFormat(lang, { day: "2-digit", month: "2-digit" }).format(new Date(iso + "T12:00:00"));
  return (
    <svg className="report-chart" viewBox={`0 0 ${W} ${H}`} role="img" aria-label={t("reports.daily")}>
      <line x1={left} x2={W} y1={0.5} y2={0.5} className="chart-grid" />
      <line x1={left} x2={W} y1={H - bottom} y2={H - bottom} className="chart-grid" />
      <text x={left - 6} y={10} textAnchor="end" className="chart-label">
        100 %
      </text>
      <text x={left - 6} y={H - bottom} textAnchor="end" className="chart-label">
        {low} %
      </text>
      {days.map((d, i) =>
        d.availability === null ? null : (
          <rect
            key={d.date}
            x={left + i * bw + bw * 0.15}
            width={bw * 0.7}
            y={Math.min(y(d.availability), H - bottom - 2)}
            height={Math.max(2, H - bottom - y(d.availability))}
            className={d.availability < target ? "bar-bad" : "bar-ok"}
          >
            <title>{`${dayLabel(d.date)}: ${formatAvailability(lang, d.availability)}`}</title>
          </rect>
        ),
      )}
      <line x1={left} x2={W} y1={y(target)} y2={y(target)} className="chart-target" />
      {days.map((d, i) =>
        i % step === 0 ? (
          <text key={d.date} x={left + i * bw + bw / 2} y={H - 4} textAnchor="middle" className="chart-label">
            {dayLabel(d.date)}
          </text>
        ) : null,
      )}
    </svg>
  );
}
