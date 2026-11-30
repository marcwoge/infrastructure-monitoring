// SPDX-License-Identifier: AGPL-3.0-only
// Public status page of a tenant (<prefix>/status/<slug>): shown without login, only public names and states.
import { useCallback, useEffect } from "react";
import { useTranslation } from "react-i18next";
import { api, ApiError, type PublicStatus } from "../api";
import { url } from "../base";
import { formatPercent, StateBadge, UptimeBars } from "../components/StatusBits";
import { formatDateTime } from "../ui";
import { usePoll } from "../usePoll";

export function PublicStatusPage({ slug }: { slug: string }) {
  const { t } = useTranslation();
  const fetchStatus = useCallback(() => api.publicStatus(slug), [slug]);
  const status = usePoll(fetchStatus, 60_000);

  useEffect(() => {
    // no theme switch on the public page: follow the visitor's system
    document.documentElement.dataset.theme = window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }, []);
  useEffect(() => {
    if (status.data) document.title = status.data.title;
  }, [status.data]);

  if (!status.data) {
    if (!status.error) return null;
    const notFound = status.error instanceof ApiError && status.error.status === 404;
    return (
      <main className="status-page">
        <p className="muted">{notFound ? t("statusPage.notFound") : t("statusPage.unavailable")}</p>
      </main>
    );
  }
  return <StatusView slug={slug} data={status.data} />;
}

/** The page itself; also the admins' preview (slug undefined: no logo request to the public endpoint). */
export function StatusView({ slug, data, logoURL }: { slug?: string; data: PublicStatus; logoURL?: string }) {
  const { t, i18n } = useTranslation();
  const lang = i18n.resolvedLanguage;
  const logo = logoURL ?? (slug && data.hasLogo ? url(`/api/v1/public/status/${encodeURIComponent(slug)}/logo?v=${data.logoVersion ?? 0}`) : undefined);
  const overall = data.state === "unknown" ? "operational" : data.state;
  return (
    <main className="status-page">
      <header className="status-head">
        {logo && <img src={logo} alt="" className="status-logo" />}
        <h1>{data.title}</h1>
        {data.description && <p className="status-description">{data.description}</p>}
      </header>

      <div className={`status-banner status-${overall}`} role="status">
        {t(`statusPage.overall.${overall}`)}
      </div>

      {data.incidents.length > 0 && (
        <section className="status-section">
          <h2>{t("statusPage.incidents")}</h2>
          {data.incidents.map((inc, i) => (
            <article key={i} className="status-notice status-notice-bad">
              <div className="strong">{inc.components.join(", ")}</div>
              <p>{inc.message || t("statusPage.defaultIncident")}</p>
              <div className="muted small">
                {t("statusPage.since", { time: formatDateTime(lang, inc.startedAt) })}
                {inc.messageAt && ` · ${t("statusPage.updated", { time: formatDateTime(lang, inc.messageAt) })}`}
              </div>
            </article>
          ))}
        </section>
      )}

      {data.maintenance.length > 0 && (
        <section className="status-section">
          <h2>{t("statusPage.maintenance")}</h2>
          {data.maintenance.map((m, i) => (
            <article key={i} className="status-notice">
              <div className="strong">
                {m.components.join(", ")}{" "}
                <span className={`badge ${m.state === "active" ? "badge-warn" : "badge-info"}`}>{t(`statusPage.maint.${m.state}`)}</span>
              </div>
              <div className="muted small">
                {formatDateTime(lang, m.startsAt)} – {formatDateTime(lang, m.endsAt)}
              </div>
            </article>
          ))}
        </section>
      )}

      <section className="status-section">
        <h2>{t("statusPage.components")}</h2>
        <ul className="status-components">
          {data.components.map((c) => (
            <li key={c.name}>
              <div className="status-component-head">
                <span className="strong">{c.name}</span>
                <StateBadge state={c.state} />
              </div>
              {data.historyDays > 0 && (
                <>
                  <UptimeBars days={c.days} />
                  <div className="status-component-foot muted small">
                    <span>{t("statusPage.daysAgo", { count: data.historyDays })}</span>
                    <span>{t("statusPage.uptime", { value: formatPercent(lang, c.uptime) })}</span>
                    <span>{t("statusPage.today")}</span>
                  </div>
                </>
              )}
            </li>
          ))}
        </ul>
      </section>

      <footer className="muted small status-foot">{t("statusPage.updatedAt", { time: formatDateTime(lang, data.updatedAt) })}</footer>
    </main>
  );
}
