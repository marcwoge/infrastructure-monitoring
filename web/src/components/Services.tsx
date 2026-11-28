// SPDX-License-Identifier: AGPL-3.0-only
import { useCallback, useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, type ServiceState, type ServiceSummary } from "../api";
import { ErrorBanner, useAction } from "../ui";

type Filter = "problems" | "running" | "all";

const BADGE: Record<string, string> = { running: "badge-up", starting: "badge-warn", failed: "badge-down", inactive: "badge-off" };

/** Short summary: "33 running · 2 failed · 58 not started (normal)". */
export function ServiceSummaryText({ s }: { s: ServiceSummary }) {
  const { t } = useTranslation();
  const parts = [t("services.sum.running", { count: s.running })];
  if (s.starting) parts.push(t("services.sum.starting", { count: s.starting }));
  parts.push(t("services.sum.failed", { count: s.failed }));
  if (s.ignored) parts.push(t("services.sum.ignored", { count: s.ignored }));
  parts.push(t("services.sum.inactive", { count: s.inactive }));
  return <>{parts.join(" · ")}</>;
}

/**
 * Services with their state: of one system (hostId) or of all visible systems. Problems first; operators can mark
 * a failed service as expected ("ignore") so that it neither counts as a problem nor raises an alert.
 */
export function ServicesTable({ hostId, canIgnore, compact }: { hostId?: number; canIgnore: boolean; compact?: boolean }) {
  const { t } = useTranslation();
  const [data, setData] = useState<{ services: ServiceState[]; summary: ServiceSummary }>();
  const [filter, setFilter] = useState<Filter>("problems");
  const [q, setQ] = useState("");
  const [host, setHost] = useState("");
  const load = useAction();
  const act = useAction();

  const reload = useCallback(() => void load.run(async () => setData(await api.services(hostId))), [hostId]);
  useEffect(reload, [reload]);

  const hosts = useMemo(() => [...new Set((data?.services ?? []).map((s) => s.host))].sort(), [data]);
  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return (data?.services ?? []).filter((s) => {
      // starting units are usually short one-off tasks (timers), not problems
      if (filter === "problems" && s.state !== "failed") return false;
      if (filter === "running" && s.state !== "running") return false;
      if (host && s.host !== host) return false;
      return !needle || s.name.toLowerCase().includes(needle) || (s.displayName ?? "").toLowerCase().includes(needle) || s.host.toLowerCase().includes(needle);
    });
  }, [data, filter, q, host]);

  const toggle = (s: ServiceState) =>
    void act.run(() => api.setServiceIgnored({ tenant: s.tenant, host: s.host, service: s.name, ignored: !s.ignored })).then(reload);

  if (!data) return load.error ? <ErrorBanner text={load.error} /> : <p className="muted small">{t("common.loading")}</p>;
  const shown = compact && filter !== "all" ? rows.slice(0, 50) : rows;

  return (
    <div className="services">
      <p className="small">
        <ServiceSummaryText s={data.summary} />
      </p>
      <ErrorBanner text={load.error ?? act.error} />
      <div className="row services-filter">
        <div className="segmented" role="tablist">
          {(["problems", "running", "all"] as const).map((f) => (
            <button key={f} type="button" role="tab" aria-selected={filter === f} className={filter === f ? "active" : ""} onClick={() => setFilter(f)}>
              {t(`services.filter.${f}`)}
            </button>
          ))}
        </div>
        {hostId === undefined && hosts.length > 1 && (
          <select value={host} onChange={(e) => setHost(e.target.value)} aria-label={t("services.host")}>
            <option value="">{t("services.allHosts")}</option>
            {hosts.map((h) => (
              <option key={h} value={h}>
                {h}
              </option>
            ))}
          </select>
        )}
        <input type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder={t("services.search")} />
      </div>
      {rows.length === 0 ? (
        <p className={filter === "problems" ? "ok-text small" : "muted small"}>{filter === "problems" ? t("services.noProblems") : t("services.none")}</p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                {hostId === undefined && <th>{t("services.host")}</th>}
                <th>{t("services.service")}</th>
                <th>{t("services.state")}</th>
                <th>{t("services.reported")}</th>
                {canIgnore && <th />}
              </tr>
            </thead>
            <tbody>
              {shown.map((s) => (
                <tr key={s.tenant + s.host + s.name} className={s.ignored ? "row-muted" : undefined}>
                  {hostId === undefined && (
                    <td className="nowrap">
                      <span className="strong">{s.host}</span> <span className="muted small">{s.tenant}</span>
                    </td>
                  )}
                  <td className="wrap">
                    <span className="strong">{s.displayName || s.name}</span>
                    {s.displayName && !s.displayName.includes(s.name) && <span className="muted small"> ({s.name})</span>}
                  </td>
                  <td className="nowrap">
                    <span
                      className={`badge ${s.ignored ? "badge-off" : BADGE[s.state] ?? "badge-off"}`}
                      title={s.defaultIgnored ? t("services.defaultIgnoredHint") : undefined}
                    >
                      {s.ignored ? t("services.ignored") : t(`services.states.${s.state}`)}
                    </span>
                  </td>
                  <td className="small muted nowrap">
                    {s.raw}
                    {s.startMode && ` · ${t("services.startMode")}: ${s.startMode}`}
                  </td>
                  {canIgnore && (
                    <td className="actions">
                      {(s.state === "failed" || s.ignored) && !s.defaultIgnored && (
                        <button type="button" className="btn btn-small" disabled={act.busy} onClick={() => toggle(s)} title={t("services.ignoreHint")}>
                          {s.ignored ? t("services.unignore") : t("services.ignore")}
                        </button>
                      )}
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
          {shown.length < rows.length && <p className="muted small">{t("services.more", { count: rows.length - shown.length })}</p>}
        </div>
      )}
    </div>
  );
}
