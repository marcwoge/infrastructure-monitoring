// SPDX-License-Identifier: AGPL-3.0-only
// Maintenance windows: banner for overview/detail pages and the management panel.
import { useCallback, useMemo, useState, type FormEvent } from "react";
import type { TFunction } from "i18next";
import { useTranslation } from "react-i18next";
import { api, type Host, type MaintenanceInput, type MaintenanceWindow, type User } from "../api";
import { ErrorBanner, Field, formatDateTime, useAction } from "../ui";
import { usePoll } from "../usePoll";

const POLL_MS = 60_000;
const DURATIONS = [30, 60, 120, 240, 480, 1440];

/** Same rule as the server: does the window apply to these labels? */
export function covers(w: MaintenanceWindow, tenant: string, site: string, host: string) {
  if (w.tenant === "") return true;
  if (w.tenant !== tenant) return false;
  if (w.host) return w.host === host;
  if (w.site) return w.site === site;
  return true;
}

export function scopeText(t: TFunction, w: Pick<MaintenanceWindow, "tenant" | "site" | "host">) {
  if (!w.tenant) return t("maintenance.scope.all");
  if (w.host) return t("maintenance.scopeHost", { tenant: w.tenant, host: w.host });
  if (w.site) return t("maintenance.scopeSite", { tenant: w.tenant, site: w.site });
  return t("maintenance.scopeTenant", { tenant: w.tenant });
}

export function useMaintenance() {
  const fetch = useCallback(() => api.maintenance(), []);
  return usePoll(fetch, POLL_MS);
}

/** Shows active windows (all, or only those covering one system). */
export function MaintenanceBanner(props: { windows?: MaintenanceWindow[]; target?: { tenant: string; site: string; host: string } }) {
  const { t, i18n } = useTranslation();
  const active = (props.windows ?? []).filter(
    (w) => w.state === "active" && (!props.target || covers(w, props.target.tenant, props.target.site, props.target.host)),
  );
  if (active.length === 0) return null;
  return (
    <div className="banner-maint" role="status">
      <strong>{t("maintenance.banner")}</strong>
      <ul>
        {active.map((w) => (
          <li key={w.id}>
            {scopeText(t, w)} – {w.reason} · {t("maintenance.until", { time: formatDateTime(i18n.resolvedLanguage, w.endsAt) })}{" "}
            <a href="#/alerts/maintenance" className="small">
              {t("maintenance.manage")}
            </a>
          </li>
        ))}
      </ul>
    </div>
  );
}

type Scope = "all" | "tenant" | "site" | "host";

/** datetime-local value → ISO (local time of the browser). */
const toISO = (v: string) => (v ? new Date(v).toISOString() : undefined);

export function MaintenancePanel({ user }: { user: User }) {
  const { t, i18n } = useTranslation();
  const lang = i18n.resolvedLanguage;
  const list = useMaintenance();
  const fetchHosts = useCallback(() => api.hosts(), []);
  const hosts = usePoll(fetchHosts, POLL_MS);
  const create = useAction();
  const remove = useAction();
  const canEdit = user.role === "admin" || user.role === "operator";
  const unrestricted = user.role === "admin" || user.tenants === null;

  const [scope, setScope] = useState<Scope>("host");
  const [tenant, setTenant] = useState("");
  const [site, setSite] = useState("");
  const [host, setHost] = useState("");
  const [start, setStart] = useState("");
  const [duration, setDuration] = useState<number | "custom">(60);
  const [end, setEnd] = useState("");
  const [reason, setReason] = useState("");

  const all: Host[] = hosts.data?.hosts ?? [];
  const tenants = useMemo(() => [...new Set(all.map((h) => h.tenant).filter(Boolean))].sort(), [all]);
  const tenantHosts = all.filter((h) => h.tenant === tenant);
  const sites = [...new Set(tenantHosts.map((h) => h.site).filter(Boolean))].sort();

  const submit = (e: FormEvent) => {
    e.preventDefault();
    const input: MaintenanceInput = {
      tenant: scope === "all" ? "" : tenant,
      site: scope === "site" ? site : "",
      host: scope === "host" ? host : "",
      reason,
      startsAt: toISO(start),
    };
    if (duration === "custom") input.endsAt = toISO(end);
    else input.durationMinutes = duration;
    void create.run(() => api.createMaintenance(input)).then((r) => {
      if (r) {
        setReason("");
        list.refresh();
      }
    });
  };

  const windows = list.data?.windows ?? [];
  const fieldErr = (f: string) => (create.field === f ? create.error : undefined);
  const stateBadge = (w: MaintenanceWindow) =>
    w.state === "active" ? "badge-warn" : w.state === "planned" ? "badge-info" : "badge-off";

  return (
    <>
      {canEdit && (
        <form className="form form-inline" onSubmit={submit}>
          <Field label={t("maintenance.scope.label")}>
            <select value={scope} onChange={(e) => setScope(e.target.value as Scope)}>
              <option value="host">{t("maintenance.scope.host")}</option>
              <option value="site">{t("maintenance.scope.site")}</option>
              <option value="tenant">{t("maintenance.scope.tenant")}</option>
              {unrestricted && <option value="all">{t("maintenance.scope.all")}</option>}
            </select>
          </Field>
          {scope !== "all" && (
            <Field label={t("hosts.col.tenant")} error={fieldErr("tenant")}>
              <select value={tenant} required onChange={(e) => (setTenant(e.target.value), setSite(""), setHost(""))}>
                <option value="" disabled>
                  {t("maintenance.choose")}
                </option>
                {tenants.map((x) => (
                  <option key={x}>{x}</option>
                ))}
              </select>
            </Field>
          )}
          {scope === "site" && (
            <Field label={t("hosts.col.site")} error={fieldErr("site")}>
              <select value={site} required onChange={(e) => setSite(e.target.value)}>
                <option value="" disabled>
                  {t("maintenance.choose")}
                </option>
                {sites.map((x) => (
                  <option key={x}>{x}</option>
                ))}
              </select>
            </Field>
          )}
          {scope === "host" && (
            <Field label={t("hosts.col.host")} error={fieldErr("host")}>
              <select value={host} required onChange={(e) => setHost(e.target.value)}>
                <option value="" disabled>
                  {t("maintenance.choose")}
                </option>
                {tenantHosts.map((h) => (
                  <option key={h.id}>{h.host}</option>
                ))}
              </select>
            </Field>
          )}
          <Field label={t("maintenance.start")} hint={t("maintenance.startHint")} error={fieldErr("startsAt")}>
            <input type="datetime-local" value={start} onChange={(e) => setStart(e.target.value)} />
          </Field>
          <Field label={t("maintenance.duration")} error={duration !== "custom" ? fieldErr("endsAt") : undefined}>
            <select value={duration} onChange={(e) => setDuration(e.target.value === "custom" ? "custom" : Number(e.target.value))}>
              {DURATIONS.map((m) => (
                <option key={m} value={m}>
                  {m < 60 ? t("maintenance.minutes", { count: m }) : t("maintenance.hours", { count: m / 60 })}
                </option>
              ))}
              <option value="custom">{t("maintenance.customEnd")}</option>
            </select>
          </Field>
          {duration === "custom" && (
            <Field label={t("maintenance.end")} error={fieldErr("endsAt")}>
              <input type="datetime-local" value={end} required onChange={(e) => setEnd(e.target.value)} />
            </Field>
          )}
          <Field label={t("maintenance.reason")} error={fieldErr("reason")}>
            <input value={reason} required maxLength={500} onChange={(e) => setReason(e.target.value)} placeholder={t("maintenance.reasonPlaceholder")} />
          </Field>
          <button type="submit" className="btn btn-primary" disabled={create.busy}>
            {t("maintenance.create")}
          </button>
          {!create.field && <ErrorBanner text={create.error} />}
        </form>
      )}

      <ErrorBanner text={remove.error ?? (list.error && !list.data ? t("errors.api") : undefined)} />
      {windows.length === 0 ? (
        <p className="muted">{t("maintenance.none")}</p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{t("alerts.state")}</th>
                <th>{t("maintenance.scope.label")}</th>
                <th>{t("maintenance.reason")}</th>
                <th>{t("maintenance.start")}</th>
                <th>{t("maintenance.end")}</th>
                <th>{t("maintenance.createdBy")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {windows.map((w) => (
                <tr key={w.id}>
                  <td>
                    <span className={`badge ${stateBadge(w)}`}>{t(`maintenance.state.${w.state}`)}</span>
                  </td>
                  <td className="strong">{scopeText(t, w)}</td>
                  <td className="wrap">{w.reason}</td>
                  <td className="num">{formatDateTime(lang, w.startsAt)}</td>
                  <td className="num">{formatDateTime(lang, w.endsAt)}</td>
                  <td>{w.createdBy ?? "–"}</td>
                  <td className="actions">
                    {canEdit && w.state !== "ended" && (unrestricted || w.tenant !== "") && (
                      <button
                        type="button"
                        className="btn btn-small"
                        disabled={remove.busy}
                        onClick={() => {
                          const q = w.state === "active" ? t("maintenance.confirmEnd") : t("maintenance.confirmDelete");
                          if (window.confirm(q)) void remove.run(() => api.deleteMaintenance(w.id)).then(list.refresh);
                        }}
                      >
                        {w.state === "active" ? t("maintenance.endNow") : t("maintenance.delete")}
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <p className="muted small">{t("maintenance.hint")}</p>
    </>
  );
}
