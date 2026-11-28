// SPDX-License-Identifier: AGPL-3.0-only
import { useCallback, useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, type Channel, type ReportSettings } from "../../api";
import { ErrorBanner, formatDateTime, useAction } from "../../ui";

/** SLA target and monthly report e-mail per tenant. */
export function ReportsSettings() {
  const { t } = useTranslation();
  const [settings, setSettings] = useState<ReportSettings[]>([]);
  const [channels, setChannels] = useState<Channel[]>([]);
  const list = useAction();

  const load = useCallback(() => {
    void list.run(async () => {
      const [s, c] = await Promise.all([api.reportSettings(), api.channels()]);
      setSettings(s.settings);
      setChannels(c.channels.filter((ch) => ch.type === "email"));
    });
  }, []);
  useEffect(load, [load]);

  return (
    <section className="card">
      <h2>{t("settings.reports.title")}</h2>
      <p className="muted small">{t("settings.reports.intro")}</p>
      <ErrorBanner text={list.error} />
      {channels.length === 0 && <p className="muted small">{t("settings.reports.noChannel")}</p>}
      {settings.length === 0 ? (
        <p className="muted">{t("settings.tokens.needTenant")}</p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{t("settings.reports.tenant")}</th>
                <th>{t("settings.reports.slaTarget")}</th>
                <th>{t("settings.reports.monthly")}</th>
                <th>{t("settings.reports.channel")}</th>
                <th>{t("settings.reports.recipients")}</th>
                <th>{t("settings.reports.language")}</th>
                <th>{t("settings.reports.lastDelivery")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {settings.map((s) => (
                <SettingsRow key={s.tenantId} s={s} channels={channels} onSaved={load} />
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function SettingsRow({ s, channels, onSaved }: { s: ReportSettings; channels: Channel[]; onSaved: () => void }) {
  const { t, i18n } = useTranslation();
  const save = useAction();
  const send = useAction();
  const [target, setTarget] = useState(String(s.slaTarget));
  const [enabled, setEnabled] = useState(s.enabled);
  const [channelId, setChannelId] = useState<number | null>(s.channelId);
  const [recipients, setRecipients] = useState(s.recipients.join(", "));
  const [locale, setLocale] = useState(s.locale);
  const [notice, setNotice] = useState<string>();

  const submit = async () => {
    setNotice(undefined);
    const r = await save.run(() =>
      api.saveReportSettings(s.tenantId, {
        slaTarget: Number(target.replace(",", ".")),
        enabled,
        channelId,
        recipients: recipients
          .split(/[,;\s]+/)
          .map((x) => x.trim())
          .filter(Boolean),
        locale,
      }),
    );
    if (r) {
      setNotice(t("common.saved"));
      onSaved();
    }
  };

  const sendNow = async () => {
    setNotice(undefined);
    const r = await send.run(() => api.sendReport(s.tenantId));
    if (r) setNotice(t("settings.reports.sent", { period: r.period, count: r.recipients }));
  };

  const d = s.lastDelivery;
  const error = save.error ?? send.error;
  return (
    <tr>
      <td className="strong">
        {s.tenantName}
        {error && <div className="field-error">{error}</div>}
        {notice && <div className="muted small">{notice}</div>}
      </td>
      <td>
        <input
          className="input-narrow"
          inputMode="decimal"
          aria-label={t("settings.reports.slaTarget")}
          aria-invalid={save.field === "slaTarget" || undefined}
          value={target}
          onChange={(e) => setTarget(e.target.value)}
        />{" "}
        %
      </td>
      <td>
        <input type="checkbox" aria-label={t("settings.reports.monthly")} checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
      </td>
      <td>
        <select
          aria-label={t("settings.reports.channel")}
          aria-invalid={save.field === "channelId" || undefined}
          value={channelId ?? ""}
          onChange={(e) => setChannelId(e.target.value ? Number(e.target.value) : null)}
        >
          <option value="">–</option>
          {channels.map((c) => (
            <option key={c.id} value={c.id}>
              {c.name}
            </option>
          ))}
        </select>
      </td>
      <td>
        <input
          className="recipients-input"
          aria-label={t("settings.reports.recipients")}
          aria-invalid={save.field === "recipients" || undefined}
          placeholder={t("settings.reports.recipientsHint")}
          value={recipients}
          onChange={(e) => setRecipients(e.target.value)}
        />
      </td>
      <td>
        <select aria-label={t("settings.reports.language")} value={locale} onChange={(e) => setLocale(e.target.value)}>
          <option value="de">Deutsch</option>
          <option value="en">English</option>
        </select>
      </td>
      <td className="small">
        {d ? (
          <>
            <span className={`badge ${d.status === "sent" ? "badge-up" : d.status === "failed" ? "badge-down" : "badge-info"}`}>
              {t(`settings.reports.status.${d.status}`)}
            </span>{" "}
            {d.period}
            <div className="muted">{formatDateTime(i18n.resolvedLanguage, d.updatedAt)}</div>
            {d.error && <div className="error small">{d.error}</div>}
          </>
        ) : (
          <span className="muted">–</span>
        )}
      </td>
      <td className="actions nowrap">
        <button type="button" className="btn btn-small btn-primary" disabled={save.busy} onClick={() => void submit()}>
          {t("common.save")}
        </button>{" "}
        <button
          type="button"
          className="btn btn-small"
          disabled={send.busy || !s.channelId}
          title={t("settings.reports.sendNowHint")}
          onClick={() => void sendNow()}
        >
          {t("settings.reports.sendNow")}
        </button>
      </td>
    </tr>
  );
}
