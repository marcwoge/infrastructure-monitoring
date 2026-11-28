// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { publicURL } from "../../base";
import { api, type Channel, type WatchdogSettings, type WatchdogState } from "../../api";
import { CopyBlock, PlainHTTPWarning } from "../../components/InstallCommands";
import { safeLocale } from "../../locale";
import { ErrorBanner, Field, useAction } from "../../ui";

/** The built-in push server runs on the Ironwatch host and would fail together with it. */
const bundled = (c: Channel) => c.type === "ntfy" && !c.config.serverUrl;

export function WatchdogSettingsPage() {
  const { t, i18n } = useTranslation();
  const [st, setSt] = useState<WatchdogState>();
  const [s, setS] = useState<WatchdogSettings>();
  const [channels, setChannels] = useState<Channel[]>([]);
  const [token, setToken] = useState<string>();
  const [saved, setSaved] = useState(false);
  const load = useAction();
  const save = useAction();
  const tok = useAction();

  const apply = (r: WatchdogState) => {
    setSt(r);
    setS(r.settings);
  };

  useEffect(() => {
    void load.run(async () => {
      const [w, c] = await Promise.all([api.watchdog(), api.channels()]);
      apply(w);
      setChannels(c.channels);
    });
    const id = window.setInterval(() => void api.watchdog().then((w) => setSt(w)).catch(() => undefined), 30_000);
    return () => window.clearInterval(id);
  }, []);

  if (!s || !st) return <ErrorBanner text={load.error} />;

  const edit = (patch: Partial<WatchdogSettings>) => {
    setSaved(false);
    setS({ ...s, ...patch });
  };
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setSaved(false);
    const r = await save.run(() => api.saveWatchdog(s));
    if (r) {
      apply(r);
      setSaved(true);
    }
  };
  const newToken = async () => {
    if (st.hasToken && !window.confirm(t("settings.watchdog.tokenReplaceConfirm"))) return;
    const r = await tok.run(() => api.watchdogToken());
    if (r) {
      setToken(r.token);
      setSt({ ...st, hasToken: true, tokenPrefix: r.prefix, tokenCreatedAt: new Date().toISOString() });
    }
  };
  const fmt = (iso: string) => new Date(iso).toLocaleString(safeLocale(i18n.language));
  const err = (f: string) => (save.field === f ? save.error : undefined);
  const command = `curl -fsSL ${publicURL()}/install/watchdog.sh | sudo IRONWATCH_WATCHDOG_TOKEN=${token ?? "iww_…"} bash`;

  let status: { cls: string; text: string };
  if (!s.enabled || !st.hasToken) status = { cls: "badge", text: t("settings.watchdog.statusOff") };
  else if (st.state === "down") status = { cls: "badge badge-down", text: t("settings.watchdog.statusSilent") };
  else if (!st.lastContact) status = { cls: "badge badge-warn", text: t("settings.watchdog.statusWaiting") };
  else status = { cls: "badge badge-up", text: t("settings.watchdog.statusOk") };

  return (
    <section className="card">
      <h2>{t("settings.watchdog.title")}</h2>
      <p className="muted small">{t("settings.watchdog.intro")}</p>

      <div className="subsection">
        <h3>{t("settings.watchdog.status")}</h3>
        <p>
          <span className={status.cls}>{status.text}</span>{" "}
          {st.lastContact && (
            <span className="muted small">
              {t("settings.watchdog.lastContact", { time: fmt(st.lastContact), ip: st.lastContactIp || "–" })}
            </span>
          )}
        </p>
      </div>

      <form className="form" onSubmit={submit}>
        {save.error && !save.field && <ErrorBanner text={save.error} />}
        {saved && <div className="banner-ok">{t("common.saved")}</div>}
        <label className="check">
          <input type="checkbox" checked={s.enabled} onChange={(e) => edit({ enabled: e.target.checked })} />
          {t("settings.watchdog.enabled")}
        </label>

        <fieldset className="field">
          <legend className="field-label">{t("settings.watchdog.channels")}</legend>
          <div className="checklist">
            {channels.length === 0 && <span className="muted small">{t("settings.watchdog.noChannels")}</span>}
            {channels.map((c) => (
              <label key={c.id} className="check">
                <input
                  type="checkbox"
                  disabled={bundled(c)}
                  checked={s.channelIds.includes(c.id)}
                  onChange={(e) =>
                    edit({ channelIds: e.target.checked ? [...s.channelIds, c.id] : s.channelIds.filter((id) => id !== c.id) })
                  }
                />
                {c.name}
                {bundled(c) && <span className="muted small"> – {t("settings.watchdog.bundledNtfy")}</span>}
              </label>
            ))}
          </div>
          {err("channelIds") ? (
            <span className="field-error">{err("channelIds")}</span>
          ) : (
            <span className="field-hint">{t("settings.watchdog.channelsHint")}</span>
          )}
        </fieldset>

        <div className="grid-2">
          <Field label={t("settings.watchdog.interval")} hint={t("settings.watchdog.intervalHint")} error={err("intervalSeconds")}>
            <input type="number" min={15} max={900} value={s.intervalSeconds} onChange={(e) => edit({ intervalSeconds: Number(e.target.value) })} />
          </Field>
          <Field label={t("settings.watchdog.failAfter")} hint={t("settings.watchdog.failAfterHint")} error={err("failAfter")}>
            <input type="number" min={1} max={20} value={s.failAfter} onChange={(e) => edit({ failAfter: Number(e.target.value) })} />
          </Field>
          <Field label={t("settings.watchdog.repeat")} hint={t("settings.watchdog.repeatHint")} error={err("repeatMinutes")}>
            <input type="number" min={0} max={10080} value={s.repeatMinutes} onChange={(e) => edit({ repeatMinutes: Number(e.target.value) })} />
          </Field>
          <Field label={t("settings.watchdog.locale")} error={err("locale")}>
            <select value={s.locale} onChange={(e) => edit({ locale: e.target.value })}>
              <option value="de">Deutsch</option>
              <option value="en">English</option>
            </select>
          </Field>
        </div>
        <div className="row">
          <button className="btn btn-primary" disabled={save.busy}>
            {t("common.save")}
          </button>
        </div>
      </form>

      <div className="subsection">
        <h3>{t("settings.watchdog.install")}</h3>
        <p className="muted small">{t("settings.watchdog.installIntro")}</p>
        <PlainHTTPWarning />
        {tok.error && <ErrorBanner text={tok.error} />}
        <p className="muted small">
          {st.hasToken && st.tokenCreatedAt
            ? t("settings.watchdog.tokenInfo", { prefix: st.tokenPrefix, time: fmt(st.tokenCreatedAt) })
            : t("settings.watchdog.noToken")}
        </p>
        <div className="row">
          <button type="button" className="btn" disabled={tok.busy} onClick={() => void newToken()}>
            {st.hasToken ? t("settings.watchdog.tokenRenew") : t("settings.watchdog.tokenCreate")}
          </button>
        </div>
        {token && <p className="banner-ok small">{t("settings.watchdog.tokenOnce")}</p>}
        <CopyBlock text={command} />
        <p className="muted small">{t("settings.watchdog.installHint")}</p>
      </div>
    </section>
  );
}
