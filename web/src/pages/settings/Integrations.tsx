// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { api, type FirmwareMatching, type Integrations, type ThreatIntelStatus } from "../../api";
import { ErrorBanner, Field, SecretCallout, formatDateTime, useAction } from "../../ui";

export function IntegrationsSettings() {
  const { t, i18n } = useTranslation();
  const [s, setS] = useState<Integrations>();
  const [intel, setIntel] = useState<ThreatIntelStatus>();
  const [firmware, setFirmware] = useState<FirmwareMatching>();
  const [credsKnown, setCredsKnown] = useState(false);
  const [creds, setCreds] = useState<{ username: string; password: string }>();
  const [saved, setSaved] = useState(false);
  const load = useAction();
  const save = useAction();

  useEffect(() => {
    void load.run(async () => {
      const r = await api.integrations();
      setS(r.settings);
      setCredsKnown(r.wazuhCredentialsKnown);
      setIntel(r.threatIntel);
      setFirmware(r.firmware);
    });
  }, []);

  if (!s) return <ErrorBanner text={load.error} />;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setSaved(false);
    const r = await save.run(() => api.saveIntegrations(s));
    if (r) {
      setS(r.settings);
      setIntel(r.threatIntel);
      setFirmware(r.firmware);
      setSaved(true);
    }
  };

  const dashboardUrl = s.wazuh.dashboardUrl || `https://${window.location.hostname}:8443`;

  return (
    <section className="card">
      <h2>{t("settings.integrations.wazuh")}</h2>
      <p className="muted small">{t("settings.integrations.wazuhIntro")}</p>
      <form className="form" onSubmit={submit}>
        {save.error && !save.field && <ErrorBanner text={save.error} />}
        {saved && <div className="banner-ok">{t("common.saved")}</div>}
        <label className="check">
          <input
            type="checkbox"
            checked={s.wazuh.enabled}
            onChange={(e) => {
              setSaved(false);
              setS({ ...s, wazuh: { ...s.wazuh, enabled: e.target.checked } });
            }}
          />
          {t("settings.integrations.wazuhEnabled")}
        </label>
        <Field
          label={t("settings.integrations.dashboardUrl")}
          hint={t("settings.integrations.dashboardUrlHint", { url: `https://${window.location.hostname}:8443` })}
          error={save.field === "wazuh.dashboardUrl" ? save.error : undefined}
        >
          <input
            type="url"
            value={s.wazuh.dashboardUrl}
            placeholder="https://"
            onChange={(e) => {
              setSaved(false);
              setS({ ...s, wazuh: { ...s.wazuh, dashboardUrl: e.target.value } });
            }}
          />
        </Field>
        <h3>{t("settings.integrations.threatIntel")}</h3>
        <p className="muted small">{t("settings.integrations.threatIntelIntro")}</p>
        <label className="check">
          <input
            type="checkbox"
            checked={s.threatIntel.enabled}
            onChange={(e) => {
              setSaved(false);
              setS({ ...s, threatIntel: { ...s.threatIntel, enabled: e.target.checked } });
            }}
          />
          {t("settings.integrations.threatIntelEnabled")}
        </label>
        {intel?.enabled && (
          <p className="small">
            {intel.kevCount > 0 || intel.epssCount > 0
              ? t("settings.integrations.threatIntelStatus", {
                  kev: intel.kevCount,
                  kevDate: intel.kevDate ?? "–",
                  epss: intel.epssCount,
                  epssDate: intel.epssDate ?? "–",
                  debian: intel.debianCount ?? 0,
                  updated: formatDateTime(i18n.resolvedLanguage, intel.updatedAt ?? null),
                })
              : t("settings.integrations.threatIntelPending")}
            {intel.error && <span className="error"> {t("settings.integrations.threatIntelError", { error: intel.error })}</span>}
          </p>
        )}
        {intel?.enabled && (intel.eolCount ?? 0) > 0 && (
          <p className="small">{t("settings.integrations.threatIntelEOL", { count: intel.eolCount, date: intel.eolDate ?? "–" })}</p>
        )}
        <label className="check">
          <input
            type="checkbox"
            checked={s.threatIntel.firmware !== false}
            onChange={(e) => {
              setSaved(false);
              setS({ ...s, threatIntel: { ...s.threatIntel, firmware: e.target.checked } });
            }}
          />
          {t("settings.integrations.firmwareEnabled")}
        </label>
        <p className="muted small">{t("settings.integrations.firmwareHint")}</p>
        {firmware?.enabled && firmware.products > 0 && (
          <p className="small">
            {t("settings.integrations.firmwareStatus", {
              loaded: firmware.loaded,
              products: firmware.products,
              items: firmware.items,
              updated: formatDateTime(i18n.resolvedLanguage, firmware.lastRun ?? null),
            })}
            {firmware.failed > 0 && <span className="error"> {t("settings.integrations.firmwareFailed", { count: firmware.failed })}</span>}
            {!firmware.apiKey && <span className="muted"> {t("settings.integrations.firmwareNoKey")}</span>}
          </p>
        )}
        <div className="row">
          <button className="btn btn-primary" disabled={save.busy}>
            {t("common.save")}
          </button>
          <a className="btn" href={dashboardUrl} target="_blank" rel="noreferrer">
            {t("settings.integrations.openDashboard")}
          </a>
        </div>
      </form>

      {credsKnown && (
        <div className="subsection">
          <h3>{t("settings.integrations.credentials")}</h3>
          <p className="muted small">{t("settings.integrations.credentialsIntro")}</p>
          {creds ? (
            <SecretCallout
              title={t("settings.integrations.credentialsUser", { user: creds.username })}
              value={creds.password}
              onClose={() => setCreds(undefined)}
            />
          ) : (
            <button type="button" className="btn" onClick={() => void save.run(async () => setCreds(await api.wazuhCredentials()))}>
              {t("settings.integrations.showCredentials")}
            </button>
          )}
        </div>
      )}
    </section>
  );
}
