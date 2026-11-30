// SPDX-License-Identifier: AGPL-3.0-only
import { Fragment, useCallback, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { api, type Alert, type User } from "../api";
import { describeAlert } from "../alertText";
import { MaintenancePanel } from "../components/Maintenance";
import { useExtensionViews } from "../extViews";
import { ErrorBanner, formatDateTime, useAction } from "../ui";
import { usePoll } from "../usePoll";

export function AlertsPage({ user, initialTab = "open" }: { user: User; initialTab?: "open" | "resolved" | "maintenance" }) {
  const { t, i18n } = useTranslation();
  useExtensionViews(); // names of extension alert rules
  const fetchAlerts = useCallback(() => api.alerts(), []);
  const alerts = usePoll(fetchAlerts, 15_000);
  const ack = useAction();
  const [tab, setTab] = useState<"open" | "resolved" | "maintenance">(initialTab);
  const canAck = user.role === "admin" || user.role === "operator";
  const lang = i18n.resolvedLanguage;

  const open = alerts.data?.open ?? [];
  const resolved = alerts.data?.resolved ?? [];
  const list = tab === "open" ? open : resolved;
  const row = (a: Alert, member = false) => (
    <tr key={a.id} className={member ? "incident-member" : undefined}>
      <td>
        <SeverityBadge alert={a} />
      </td>
      <td className={member ? "wrap" : "strong wrap"} title={a.details || undefined}>
        {describeAlert(t, a)}
      </td>
      <td>{a.tenant === "platform" ? t("alerts.platform") : a.tenant || "–"}</td>
      <td className="num">{formatDateTime(lang, a.startedAt)}</td>
      <td>
        {tab === "resolved" ? (
          <span className="num">
            {formatDateTime(lang, a.resolvedAt)}
            {a.maintenance && <span className="badge badge-maint">{t("maintenance.notNotified")}</span>}
          </span>
        ) : a.maintenance ? (
          <span className="badge badge-maint" title={t("maintenance.alertHint")}>
            {t("maintenance.inMaintenance")}
          </span>
        ) : a.causedBy ? (
          <span className="badge badge-maint" title={t("alerts.followOnHint")}>
            {t("alerts.followOn", { host: a.causedBy.split("/").slice(1).join("/") })}
          </span>
        ) : a.status === "pending" ? (
          <span className="muted small">{t("alerts.pending")}</span>
        ) : a.ackedBy ? (
          <span className="small">{t("alerts.ackedBy", { user: a.ackedBy })}</span>
        ) : (
          <span className="small">{t("alerts.firing")}</span>
        )}
        {a.notifications && a.notifications.length > 0 && (
          <div
            className="muted small"
            title={a.notifications
              .map((n) => `${n.channel}: ${formatDateTime(lang, n.first)}${n.last !== n.first ? ` (${t("alerts.lastSent", { time: formatDateTime(lang, n.last) })})` : ""}`)
              .join("\n")}
          >
            {t("alerts.notified", { channels: a.notifications.map((n) => n.channel).join(", ") })}
          </div>
        )}
      </td>
      <td className="actions">
        {tab === "open" && canAck && a.status === "firing" && !a.ackedBy && (
          <button type="button" className="btn btn-small" disabled={ack.busy} onClick={() => void ack.run(() => api.ackAlert(a.id)).then(alerts.refresh)}>
            {t("alerts.ack")}
          </button>
        )}
        {tab === "open" && canAck && !member && a.incidentId != null && (
          <PublicMessageEditor incidentId={a.incidentId} value={a.publicMessage ?? ""} onSaved={alerts.refresh} />
        )}
      </td>
    </tr>
  );

  return (
    <section className="card">
      <div className="card-head">
        <h2>{t("alerts.title")}</h2>
        <div className="segmented" role="tablist">
          <button type="button" role="tab" aria-selected={tab === "open"} className={tab === "open" ? "active" : ""} onClick={() => setTab("open")}>
            {t("alerts.open")} ({open.length})
          </button>
          <button type="button" role="tab" aria-selected={tab === "resolved"} className={tab === "resolved" ? "active" : ""} onClick={() => setTab("resolved")}>
            {t("alerts.resolved")}
          </button>
          <button type="button" role="tab" aria-selected={tab === "maintenance"} className={tab === "maintenance" ? "active" : ""} onClick={() => setTab("maintenance")}>
            {t("maintenance.title")}
          </button>
        </div>
      </div>
      {tab === "maintenance" ? (
        <MaintenancePanel user={user} />
      ) : (
        <>
      <ErrorBanner text={ack.error ?? (alerts.error && !alerts.data ? t("errors.api") : undefined)} />
      {list.length === 0 ? (
        <p className="muted">{tab === "open" ? t("alerts.noneOpen") : t("alerts.noneResolved")}</p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{t("alerts.severity")}</th>
                <th>{t("alerts.what")}</th>
                <th>{t("hosts.col.tenant")}</th>
                <th>{t("alerts.since")}</th>
                <th>{tab === "open" ? t("alerts.state") : t("alerts.resolvedAt")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {tab === "open"
                ? groupIncidents(list).map((g) =>
                    Array.isArray(g) ? (
                      <IncidentRows
                        key={`i${g[0].incidentId}`}
                        alerts={g}
                        canAck={canAck}
                        busy={ack.busy}
                        lang={lang}
                        row={row}
                        onAck={() => void ack.run(() => api.ackIncident(g[0].incidentId!)).then(alerts.refresh)}
                        extra={
                          canAck && <PublicMessageEditor incidentId={g[0].incidentId!} value={g[0].publicMessage ?? ""} onSaved={alerts.refresh} />
                        }
                      />
                    ) : (
                      row(g)
                    ),
                  )
                : list.map((a) => row(a))}
            </tbody>
          </table>
        </div>
      )}
      <p className="muted small">{t("alerts.ackHint")}</p>
        </>
      )}
    </section>
  );
}

const sevRank: Record<string, number> = { info: 1, warning: 2, critical: 3 };

/** Groups open alerts of the same incident (two or more) at the place of their newest alert; the first to fire
 * (of those firing at once the most severe) is the likely cause and comes first. */
function groupIncidents(list: Alert[]): (Alert | Alert[])[] {
  const byIncident = new Map<number, Alert[]>();
  for (const a of list) {
    if (a.incidentId != null) byIncident.set(a.incidentId, [...(byIncident.get(a.incidentId) ?? []), a]);
  }
  const out: (Alert | Alert[])[] = [];
  const done = new Set<number>();
  for (const a of list) {
    const members = a.incidentId != null ? byIncident.get(a.incidentId) : undefined;
    if (!members || members.length < 2) {
      out.push(a);
      continue;
    }
    if (done.has(a.incidentId!)) continue;
    done.add(a.incidentId!);
    const fired = (x: Alert) => new Date(x.firingAt ?? x.startedAt).getTime();
    out.push([...members].sort((x, y) => fired(x) - fired(y) || sevRank[y.severity] - sevRank[x.severity] || x.id - y.id));
  }
  return out;
}

function IncidentRows(props: {
  alerts: Alert[];
  canAck: boolean;
  busy: boolean;
  lang?: string;
  row: (a: Alert, member?: boolean) => ReactNode;
  onAck: () => void;
  extra?: ReactNode;
}) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const { alerts } = props;
  const cause = alerts[0];
  const top = alerts.reduce((m, a) => (sevRank[a.severity] > sevRank[m.severity] ? a : m), cause);
  const since = alerts.reduce((m, a) => (a.startedAt < m ? a.startedAt : m), cause.startedAt);
  const acked = alerts.filter((a) => a.ackedBy).length;
  const ackable = alerts.some((a) => a.status === "firing" && !a.ackedBy);
  return (
    <Fragment>
      <tr className="incident-row">
        <td>
          <SeverityBadge alert={top} />
        </td>
        <td className="strong wrap">
          <button type="button" className="btn-link incident-toggle" aria-expanded={open} title={open ? t("alerts.incidentHide") : t("alerts.incidentShow")} onClick={() => setOpen(!open)}>
            {open ? "▾" : "▸"} {t("alerts.incident", { what: describeAlert(t, cause) })}
          </button>{" "}
          <span className="muted small">{t("alerts.incidentMore", { count: alerts.length - 1 })}</span>
          {(cause.tickets ?? []).map((tk) => (
            <span key={tk.channelId} className="badge badge-info incident-ticket" title={tk.channel || undefined}>
              {t(tk.closedAt ? "alerts.ticketClosed" : "alerts.ticket", { number: tk.number })}
            </span>
          ))}
        </td>
        <td>{cause.tenant === "platform" ? t("alerts.platform") : cause.tenant || "–"}</td>
        <td className="num">{formatDateTime(props.lang, since)}</td>
        <td className="small">{acked > 0 ? t("alerts.incidentAcked", { acked, count: alerts.length }) : t("alerts.incidentCount", { count: alerts.length })}</td>
        <td className="actions">
          {props.canAck && ackable && (
            <button type="button" className="btn btn-small" disabled={props.busy} onClick={props.onAck}>
              {t("alerts.incidentAck")}
            </button>
          )}
          {props.extra}
        </td>
      </tr>
      {open && alerts.map((a) => props.row(a, true))}
    </Fragment>
  );
}

/** The message of an incident for customers (portal) and public status pages. */
function PublicMessageEditor({ incidentId, value, onSaved }: { incidentId: number; value: string; onSaved: () => void }) {
  const { t } = useTranslation();
  const [text, setText] = useState(value);
  const save = useAction();
  return (
    <details className="public-message" onToggle={(e) => (e.currentTarget as HTMLDetailsElement).open && setText(value)}>
      <summary className="btn btn-small" title={value || t("alerts.publicMessageHint")}>
        {value ? t("alerts.publicMessageEdit") : t("alerts.publicMessage")}
      </summary>
      <div className="public-message-panel">
        <label className="field">
          <span className="field-label">{t("alerts.publicMessage")}</span>
          <textarea rows={4} maxLength={2000} value={text} placeholder={t("alerts.publicMessagePlaceholder")} onChange={(e) => setText(e.target.value)} />
          <span className="field-hint">{t("alerts.publicMessageHint")}</span>
        </label>
        <ErrorBanner text={save.error} />
        <button
          type="button"
          className="btn btn-primary btn-small"
          disabled={save.busy}
          onClick={() => void save.run(() => api.setIncidentMessage(incidentId, text)).then((r) => r !== undefined && onSaved())}
        >
          {t("common.save")}
        </button>
      </div>
    </details>
  );
}

export function SeverityBadge({ alert }: { alert: Pick<Alert, "severity" | "status"> }) {
  const { t } = useTranslation();
  const cls = alert.status === "resolved" ? "badge-up" : alert.severity === "critical" ? "badge-down" : alert.severity === "warning" ? "badge-warn" : "badge-info";
  return <span className={`badge ${cls}`}>{t(`severity.${alert.severity}`)}</span>;
}
