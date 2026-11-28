// SPDX-License-Identifier: AGPL-3.0-only
import { useCallback } from "react";
import { useTranslation } from "react-i18next";
import { api, type CheckStatus, type DeviceStatus, type User } from "../api";
import { Empty, RangePicker, RANGES, Sparkline, useStoredState, type Range } from "../components/widgets";
import { formatValue } from "../format";
import { useErrorText } from "../ui";
import { usePoll } from "../usePoll";

const POLL_MS = 30_000;

export function ChecksPage({ user }: { user: User }) {
  const { t, i18n } = useTranslation();
  const errorText = useErrorText();
  const [range, setRange] = useStoredState<Range>("checks.range", "24h", RANGES);
  const fetchStatus = useCallback(() => api.checksStatus(range), [range]);
  const status = usePoll(fetchStatus, POLL_MS);
  const d = status.data;
  const lang = i18n.resolvedLanguage;

  return (
    <>
      <div className="toolbar">
        <h1 className="page-title">{t("checks.title")}</h1>
        <span className="toolbar-spacer" />
        <RangePicker value={range} onChange={setRange} />
      </div>
      {status.error && !d && <div className="banner-error">{errorText(status.error)}</div>}

      <section className="card section">
        <div className="card-head">
          <h2>{t("checks.checks")}</h2>
          {user.role === "admin" && (
            <a className="small" href="#/settings/devices">
              {t("checks.manage")}
            </a>
          )}
        </div>
        {!d ? (
          <p className="muted">{t("common.loading")}</p>
        ) : d.checks.length === 0 ? (
          <Empty>{t("checks.noChecks")}</Empty>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t("hosts.col.status")}</th>
                  <th>{t("checks.name")}</th>
                  <th>{t("checks.target")}</th>
                  <th>{t("checks.response")}</th>
                  <th>{t("checks.trend")}</th>
                  <th>{t("checks.availability", { range: t(`range.${range}`) })}</th>
                  <th>{t("checks.http")}</th>
                  <th>{t("checks.cert")}</th>
                  <th>{t("hosts.col.tenant")}</th>
                </tr>
              </thead>
              <tbody>
                {d.checks.map((c) => (
                  <CheckRow key={c.id} c={c} lang={lang} />
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="card section">
        <h2>{t("checks.devices")}</h2>
        {!d ? (
          <p className="muted">{t("common.loading")}</p>
        ) : d.devices.length === 0 ? (
          <Empty>{t("checks.noDevices")}</Empty>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t("hosts.col.status")}</th>
                  <th>{t("checks.device")}</th>
                  <th>{t("checks.address")}</th>
                  <th>{t("checks.response")}</th>
                  <th>{t("checks.trafficIn")}</th>
                  <th>{t("checks.trafficOut")}</th>
                  <th>{t("checks.traffic")}</th>
                  <th>{t("checks.ports")}</th>
                  <th>{t("checks.availability", { range: t(`range.${range}`) })}</th>
                  <th>{t("hosts.col.tenant")}</th>
                </tr>
              </thead>
              <tbody>
                {d.devices.map((dev) => (
                  <DeviceRow key={dev.id} d={dev} lang={lang} />
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}

function StateBadge({ ok, enabled }: { ok: boolean | null; enabled: boolean }) {
  const { t } = useTranslation();
  if (!enabled) return <span className="badge">{t("checks.disabled")}</span>;
  if (ok === null) return <span className="badge badge-info">{t("checks.noData")}</span>;
  return <span className={`badge ${ok ? "badge-up" : "badge-down"}`}>{ok ? t("checks.ok") : t("checks.failed")}</span>;
}

function CheckRow({ c, lang }: { c: CheckStatus; lang: string | undefined }) {
  const { t } = useTranslation();
  const certTone = c.certDays === null ? "" : c.certDays < 7 ? "error" : c.certDays < 21 ? "warn-text" : "";
  return (
    <tr className={c.enabled ? "" : "row-muted"}>
      <td>
        <StateBadge ok={c.success} enabled={c.enabled} />
      </td>
      <td className="strong">
        {c.name} <span className="muted small">{t(`settings.checks.types.${c.type}`, { defaultValue: c.type })}</span>
      </td>
      <td className="wrap small">{c.target}</td>
      <td className="num">{formatValue(lang, c.durationSec, "s")}</td>
      <td className="spark-cell">
        <Sparkline values={c.spark ?? undefined} unit="s" />
      </td>
      <td className="num">{formatValue(lang, c.availability, "%")}</td>
      <td className="num">{c.httpStatus ?? "–"}</td>
      <td className={`num ${certTone}`}>{c.certDays === null ? "–" : t("overview.days", { count: Math.floor(c.certDays) })}</td>
      <td>{c.tenantSlug}</td>
    </tr>
  );
}

function DeviceRow({ d, lang }: { d: DeviceStatus; lang: string | undefined }) {
  return (
    <tr className={d.enabled ? "" : "row-muted"}>
      <td>
        <StateBadge ok={d.up} enabled={d.enabled} />
      </td>
      <td className="strong">{d.hostId ? <a href={`#/hosts/${d.hostId}`}>{d.name}</a> : d.name}</td>
      <td>{d.address}</td>
      <td className="num">{formatValue(lang, d.responseSec, "s")}</td>
      <td className="num">{formatValue(lang, d.inBps, "bps")}</td>
      <td className="num">{formatValue(lang, d.outBps, "bps")}</td>
      <td className="spark-cell">
        <Sparkline values={d.spark ?? undefined} unit="bps" />
      </td>
      <td className="num">{d.ifTotal === null ? "–" : `${d.ifUp ?? 0}/${d.ifTotal}`}</td>
      <td className="num">{formatValue(lang, d.availability, "%")}</td>
      <td>{d.tenant}</td>
    </tr>
  );
}
