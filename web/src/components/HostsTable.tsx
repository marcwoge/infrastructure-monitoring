// SPDX-License-Identifier: AGPL-3.0-only
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { api, type Host, type HostUsage } from "../api";
import { ErrorBanner, useAction } from "../ui";
import { UsageBar } from "./widgets";

export function HostsTable(props: { hosts?: Host[]; usage?: HostUsage[]; unavailable: boolean; canDelete: boolean; onChanged: () => void }) {
  const { t, i18n } = useTranslation();
  const remove = useAction();
  const [filter, setFilter] = useState("");
  const fmt = new Intl.DateTimeFormat(i18n.resolvedLanguage, { dateStyle: "short", timeStyle: "medium" });
  const usage = new Map((props.usage ?? []).map((u) => [u.tenant + "\0" + u.host, u]));
  const f = filter.trim().toLowerCase();
  const hosts = props.hosts?.filter((h) => !f || [h.host, h.tenant, h.site, h.os].some((x) => x.toLowerCase().includes(f)));

  return (
    <section className="card">
      <div className="card-head">
        <h2>{t("hosts.title")}</h2>
        {(props.hosts?.length ?? 0) > 5 && (
          <input
            type="search"
            className="filter-input"
            placeholder={t("hosts.filter")}
            aria-label={t("hosts.filter")}
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
          />
        )}
      </div>
      <ErrorBanner text={remove.error} />
      {props.unavailable && !hosts ? (
        <p className="error">{t("hosts.unavailable")}</p>
      ) : !hosts || hosts.length === 0 ? (
        <p className="muted">{props.hosts?.length ? t("hosts.noMatch") : t("hosts.empty")}</p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{t("hosts.col.status")}</th>
                <th>{t("hosts.col.host")}</th>
                <th>{t("hosts.col.cpu")}</th>
                <th>{t("hosts.col.memory")}</th>
                <th>{t("hosts.col.disk")}</th>
                <th>{t("hosts.col.os")}</th>
                <th>{t("hosts.col.tenant")}</th>
                <th>{t("hosts.col.site")}</th>
                <th>{t("hosts.col.lastSeen")}</th>
                {props.canDelete && <th />}
              </tr>
            </thead>
            <tbody>
              {hosts.map((h) => {
                const u = usage.get(h.tenant + "\0" + h.host);
                const metrics = h.os !== "network" && h.os !== "collector";
                return (
                  <tr key={h.id}>
                    <td>
                      <span className={`badge ${h.online ? "badge-up" : "badge-down"}`}>{h.online ? t("hosts.online") : t("hosts.offline")}</span>
                      {h.maintenance && <span className="badge badge-maint">{t("maintenance.short")}</span>}
                    </td>
                    <td className="strong">
                      <a href={`#/hosts/${h.id}`}>{h.host}</a>
                    </td>
                    <td>{metrics ? <UsageBar value={u?.cpu} /> : <span className="muted">–</span>}</td>
                    <td>{metrics ? <UsageBar value={u?.memory} /> : <span className="muted">–</span>}</td>
                    <td>{metrics ? <UsageBar value={u?.disk} label={t("hosts.diskHint")} /> : <span className="muted">–</span>}</td>
                    <td>{t(`hosts.os.${h.os}`, { defaultValue: h.os || "–" })}</td>
                    <td>{h.tenant || "–"}</td>
                    <td>{h.site || "–"}</td>
                    <td className="num">{fmt.format(new Date(h.lastSeen))}</td>
                    {props.canDelete && (
                      <td className="actions">
                        {!h.online && (
                          <button
                            type="button"
                            className="btn btn-small btn-danger"
                            title={t("hosts.removeHint")}
                            onClick={() => {
                              if (window.confirm(t("hosts.confirmRemove", { host: h.host })))
                                void remove.run(() => api.deleteHost(h.id)).then(props.onChanged);
                            }}
                          >
                            {t("hosts.remove")}
                          </button>
                        )}
                      </td>
                    )}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
