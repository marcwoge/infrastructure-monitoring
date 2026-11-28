// SPDX-License-Identifier: AGPL-3.0-only
import { useMemo } from "react";
import { useTranslation } from "react-i18next";
import type { Alert, Host } from "../api";
import { describeAlert } from "../alertText";
import { useStoredState } from "./widgets";

export type Light = "bad" | "warn" | "ok" | "maint";

export type SystemStatus = { host: Host; light: Light; reasons: Alert[] };

const ORDER: Record<Light, number> = { bad: 0, warn: 1, maint: 2, ok: 3 };

/**
 * Traffic light per system: maintenance → maint; offline or a firing critical alert → bad; a firing warning →
 * warn; otherwise ok. Alerts silenced by a maintenance window and info alerts do not count.
 */
export function systemStatuses(hosts: Host[], alerts: Alert[]): SystemStatus[] {
  const byHost = new Map<string, Alert[]>();
  for (const a of alerts) {
    if (a.status !== "firing" || a.maintenance || !a.host || a.severity === "info") continue;
    const key = a.tenant + "\u0000" + a.host;
    byHost.set(key, [...(byHost.get(key) ?? []), a]);
  }
  return hosts.map((host) => {
    const reasons = (byHost.get(host.tenant + "\u0000" + host.host) ?? []).sort((x, y) =>
      x.severity === y.severity ? x.startedAt.localeCompare(y.startedAt) : x.severity === "critical" ? -1 : 1,
    );
    let light: Light = "ok";
    if (host.maintenance) light = "maint";
    else if (!host.online || reasons.some((a) => a.severity === "critical")) light = "bad";
    else if (reasons.length > 0) light = "warn";
    return { host, light, reasons };
  });
}

const worst = (items: SystemStatus[]): Light => items.reduce<Light>((w, s) => (ORDER[s.light] < ORDER[w] ? s.light : w), "ok");

/** Overview of all systems as traffic lights, grouped by tenant and site. */
export function StatusBoard({ hosts, alerts }: { hosts?: Host[]; alerts?: Alert[] }) {
  const { t } = useTranslation();
  const [filter, setFilter] = useStoredState<"all" | "problems">("overview.statusFilter", "all", ["all", "problems"]);

  const statuses = useMemo(() => systemStatuses(hosts ?? [], alerts ?? []), [hosts, alerts]);
  const counts = useMemo(() => {
    const c: Record<Light, number> = { bad: 0, warn: 0, maint: 0, ok: 0 };
    for (const s of statuses) c[s.light]++;
    return c;
  }, [statuses]);
  const multiTenant = useMemo(() => new Set(statuses.map((s) => s.host.tenant)).size > 1, [statuses]);

  const groups = useMemo(() => {
    const shown = filter === "problems" ? statuses.filter((s) => s.light === "bad" || s.light === "warn") : statuses;
    const map = new Map<string, { tenant: string; site: string; items: SystemStatus[] }>();
    for (const s of shown) {
      const key = s.host.tenant + "\u0000" + s.host.site;
      if (!map.has(key)) map.set(key, { tenant: s.host.tenant, site: s.host.site, items: [] });
      map.get(key)!.items.push(s);
    }
    const list = [...map.values()];
    for (const g of list) g.items.sort((a, b) => ORDER[a.light] - ORDER[b.light] || a.host.host.localeCompare(b.host.host));
    // sites that need attention first
    list.sort((a, b) => ORDER[worst(a.items)] - ORDER[worst(b.items)] || (a.tenant + a.site).localeCompare(b.tenant + b.site));
    return list;
  }, [statuses, filter]);

  if (!hosts) return null;

  const reason = (s: SystemStatus) => {
    if (s.light === "maint") return t("statusBoard.reasonMaintenance");
    const lines = s.reasons.map((a) => describeAlert(t, a));
    if (!s.host.online) lines.unshift(t("statusBoard.reasonOffline"));
    return lines.length ? lines.join("\n") : t("statusBoard.reasonOk");
  };

  return (
    <section className="card section status-board">
      <div className="card-head">
        <h2>{t("statusBoard.title")}</h2>
        <div className="status-counts">
          {(["bad", "warn", "maint", "ok"] as Light[]).map((l) => (
            <span key={l} className={`status-count light-${l}`}>
              <span className="light-dot" aria-hidden="true" />
              <span className="num">{counts[l]}</span> {t(`statusBoard.light.${l}`)}
            </span>
          ))}
        </div>
        <div className="segmented">
          {(["all", "problems"] as const).map((f) => (
            <button key={f} type="button" className={filter === f ? "active" : ""} onClick={() => setFilter(f)}>
              {t(`statusBoard.filter.${f}`)}
            </button>
          ))}
        </div>
      </div>
      {statuses.length === 0 ? (
        <p className="muted small">{t("statusBoard.empty")}</p>
      ) : groups.length === 0 ? (
        <p className="ok-text small">{t("statusBoard.allGood")}</p>
      ) : (
        groups.map((g) => (
          <div key={g.tenant + "/" + g.site} className="status-group">
            <div className="status-group-head small muted">
              <span className={`light-dot light-${worst(g.items)}`} aria-hidden="true" />
              {multiTenant && <span className="strong">{g.tenant} · </span>}
              {g.site || t("statusBoard.noSite")}
            </div>
            <div className="status-items">
              {g.items.map((s) => (
                <a
                  key={s.host.id}
                  href={`#/hosts/${s.host.id}`}
                  className={`status-item light-${s.light}`}
                  title={reason(s)}
                  aria-label={`${s.host.host}: ${t(`statusBoard.light.${s.light}`)}`}
                >
                  <span className="light-dot" aria-hidden="true" />
                  <span className="status-name">{s.host.host}</span>
                  {s.reasons.length > 0 && <span className="status-badge num">{s.reasons.length}</span>}
                </a>
              ))}
            </div>
          </div>
        ))
      )}
    </section>
  );
}
