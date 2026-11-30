// SPDX-License-Identifier: AGPL-3.0-only
// Customer portal: the read-only start page of customer staff (role "customer"). Everything shown comes from
// /api/v1/portal/overview, which the server builds from what customers may see.
import { useCallback, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, type Alert, type ObjectState, type PortalOverview } from "../api";
import { describeAlert } from "../alertText";
import { StateBadge } from "../components/StatusBits";
import { ErrorBanner, formatDateTime } from "../ui";
import { usePoll } from "../usePoll";

const STATES: ObjectState[] = ["major_outage", "degraded", "maintenance", "operational"];

export function PortalPage() {
  const { t, i18n } = useTranslation();
  const lang = i18n.resolvedLanguage;
  const fetchPortal = useCallback(() => api.portal(), []);
  const portal = usePoll(fetchPortal, 30_000);
  const [filter, setFilter] = useState<ObjectState | "">("");
  const d: PortalOverview | undefined = portal.data;

  if (!d) return <ErrorBanner text={portal.error ? t("errors.api") : undefined} />;
  const count = (s: ObjectState) => d.objects.filter((o) => o.state === s).length;
  const objects = filter ? d.objects.filter((o) => o.state === filter) : d.objects;
  const multiTenant = d.tenants.length > 1;
  const tenantName = (slug: string) => d.tenants.find((x) => x.slug === slug)?.name ?? slug;

  return (
    <div className="portal">
      <section className="card">
        <div className="card-head">
          <h2>{t("portal.title", { tenants: d.tenants.map((x) => x.name).join(", ") })}</h2>
          <span className="muted small">{t("portal.updated", { time: formatDateTime(lang, d.checkedAt) })}</span>
        </div>
        <div className="portal-tiles">
          {STATES.map((s) => (
            <button key={s} type="button" className={filter === s ? "portal-tile active" : "portal-tile"} aria-pressed={filter === s} onClick={() => setFilter(filter === s ? "" : s)}>
              <span className="portal-tile-count">{count(s)}</span>
              <StateBadge state={s} />
            </button>
          ))}
        </div>
      </section>

      <section className="card">
        <h2>{t("portal.problems")}</h2>
        {d.incidents.length === 0 ? (
          <p className="muted">{t("portal.noProblems")}</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t("alerts.severity")}</th>
                  <th>{t("alerts.what")}</th>
                  {multiTenant && <th>{t("hosts.col.tenant")}</th>}
                  <th>{t("alerts.since")}</th>
                </tr>
              </thead>
              <tbody>
                {d.incidents.map((inc, i) => (
                  <tr key={inc.id || `a${i}`}>
                    <td>
                      <SeverityBadge severity={worst(inc.alerts.map((a) => a.severity))} />
                    </td>
                    <td className="wrap">
                      {inc.alerts.map((a, j) => (
                        <div key={j} className={j === 0 ? "strong" : "small"}>
                          {a.ruleKind === "other"
                            ? a.host
                              ? t("portal.otherProblem", { host: a.host })
                              : t("portal.otherProblemNoHost")
                            : describeAlert(t, { ...a, tenant: inc.tenant, value: null, baseline: null } as unknown as Alert)}
                        </div>
                      ))}
                      {inc.message && <div className="portal-message">{inc.message}</div>}
                    </td>
                    {multiTenant && <td>{tenantName(inc.tenant)}</td>}
                    <td className="num">{formatDateTime(lang, inc.startedAt)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="card">
        <h2>{t("portal.maintenance")}</h2>
        {d.maintenance.length === 0 ? (
          <p className="muted">{t("portal.noMaintenance")}</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t("maintenance.scope.label")}</th>
                  <th>{t("maintenance.start")}</th>
                  <th>{t("maintenance.end")}</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {d.maintenance.map((m, i) => (
                  <tr key={i}>
                    <td>
                      {m.host
                        ? t("portal.scopeHost", { host: m.host })
                        : m.site
                          ? t("portal.scopeSite", { site: m.site })
                          : m.tenant
                            ? tenantName(m.tenant)
                            : t("portal.scopeAll")}
                    </td>
                    <td className="num">{formatDateTime(lang, m.startsAt)}</td>
                    <td className="num">{formatDateTime(lang, m.endsAt)}</td>
                    <td>
                      <span className={`badge ${m.state === "active" ? "badge-warn" : m.state === "planned" ? "badge-info" : "badge-off"}`}>
                        {t(`portal.maint.${m.state}`)}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="card">
        <div className="card-head">
          <h2>{t("portal.objects")}</h2>
          {filter && (
            <button type="button" className="btn btn-small" onClick={() => setFilter("")}>
              {t("portal.showAll")}
            </button>
          )}
        </div>
        {objects.length === 0 ? (
          <p className="muted">{t("portal.noObjects")}</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t("portal.name")}</th>
                  <th>{t("portal.kind")}</th>
                  <th>{t("portal.site")}</th>
                  <th>{t("portal.state")}</th>
                </tr>
              </thead>
              <tbody>
                {objects.map((o) => (
                  <tr key={o.kind + o.name}>
                    <td className="strong">{o.name}</td>
                    <td>{t(`portal.kinds.${o.kind}`)}{o.type ? ` · ${o.type}` : ""}</td>
                    <td>{o.site || "–"}</td>
                    <td>
                      <StateBadge state={o.state} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
      <p className="muted small">
        {t("portal.reportsHint")} <a href="#/reports">{t("nav.reports")}</a>
      </p>
    </div>
  );
}

const sevRank: Record<string, number> = { info: 1, warning: 2, critical: 3 };

function SeverityBadge({ severity }: { severity: Alert["severity"] }) {
  const { t } = useTranslation();
  const cls = severity === "critical" ? "badge-down" : severity === "warning" ? "badge-warn" : "badge-info";
  return <span className={`badge ${cls}`}>{t(`severity.${severity}`)}</span>;
}

function worst(list: Alert["severity"][]): Alert["severity"] {
  return list.reduce((m, s) => (sevRank[s] > sevRank[m] ? s : m), list[0] ?? "info");
}
