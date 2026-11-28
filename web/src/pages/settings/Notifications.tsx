// SPDX-License-Identifier: AGPL-3.0-only
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { publicURL } from "../../base";
import { api, type Channel, type ChannelInput, type ChannelType, type NotificationSettings, type Schedule, type Severity, type Tenant } from "../../api";
import { LANGUAGES } from "../../i18n";
import { ErrorBanner, Field, formatDateTime, SecretCallout, useAction } from "../../ui";

const TYPES: ChannelType[] = ["email", "telegram", "ntfy", "webhook", "ticket"];
const SEVERITIES: Severity[] = ["info", "warning", "critical"];
const REPEAT = [0, 30, 60, 120, 240, 480, 1440];
const ZONES = ["Europe/Berlin", "Europe/Vienna", "Europe/Zurich", "Europe/London", "UTC"];
const ESCALATE = [0, 5, 10, 15, 30, 60, 120, 240, 480];
const DAYS = [1, 2, 3, 4, 5, 6, 7];
type T = (k: string, o?: Record<string, unknown>) => string;

/** Short weekday name for an ISO weekday (1 = Monday). */
function weekday(lang: string | undefined, d: number) {
  return new Intl.DateTimeFormat(lang, { weekday: "short" }).format(new Date(2026, 10, 22 + d)); // 23 Nov 2026 = Monday
}

/** e.g. "Mo.–Fr. 18:00–08:00", "Sa., So. ganztägig" */
function scheduleText(t: T, lang: string | undefined, s: Schedule) {
  const days = [...s.days].sort((a, b) => a - b);
  let d = "";
  if (days.length > 0 && days.length < 7) {
    const run = days.length > 2 && days.every((x, i) => i === 0 || x === days[i - 1] + 1);
    d = run ? `${weekday(lang, days[0])}–${weekday(lang, days[days.length - 1])}` : days.map((x) => weekday(lang, x)).join(", ");
  }
  const time = s.from === s.to ? t("settings.notifications.schedule.allDay") : `${s.from}–${s.to}`;
  return [d, time].filter(Boolean).join(" ");
}

function minutesText(t: T, m: number) {
  return m < 60 ? t("settings.notifications.minutes", { n: m }) : t("settings.notifications.hours", { count: m / 60 });
}

type Meta = { bundledNtfy: boolean; ntfyTopicHint: string; ntfyPublicUrl: string; ntfyPort: string };

export function NotificationsSettings() {
  const { t, i18n } = useTranslation();
  const [channels, setChannels] = useState<Channel[]>([]);
  const [tenants, setTenants] = useState<Tenant[]>([]);
  const [settings, setSettings] = useState<NotificationSettings>();
  const [meta, setMeta] = useState<Meta>();
  const [editing, setEditing] = useState<Channel | ChannelType>();
  const [testResult, setTestResult] = useState<{ id: number; ok: boolean; msg?: string }>();
  const list = useAction();

  const load = useCallback(() => {
    void list.run(async () => {
      const [c, tn, s] = await Promise.all([api.channels(), api.tenants(), api.notificationSettings()]);
      setChannels(c.channels);
      setTenants(tn.tenants);
      setSettings(s.settings);
      setMeta(s);
    });
  }, []);
  useEffect(load, [load]);

  const test = async (ch: Channel) => {
    setTestResult(undefined);
    try {
      await api.testChannel(ch.id);
      setTestResult({ id: ch.id, ok: true });
    } catch (e) {
      setTestResult({ id: ch.id, ok: false, msg: e instanceof Error ? e.message : String(e) });
    }
    load();
  };

  return (
    <>
      <section className="card">
        <h2>{t("settings.notifications.channels")}</h2>
        <p className="muted small">{t("settings.notifications.channelsIntro")}</p>
        <ErrorBanner text={list.error} />
        {channels.length > 0 && (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t("settings.notifications.name")}</th>
                  <th>{t("settings.notifications.type")}</th>
                  <th>{t("settings.notifications.receives")}</th>
                  <th>{t("settings.notifications.lastDelivery")}</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {channels.map((c) => (
                  <tr key={c.id} className={c.enabled ? undefined : "row-muted"}>
                    <td className="strong">{c.name}</td>
                    <td>{t(`channelTypes.${c.type}`)}</td>
                    <td className="small wrap">
                      {t("settings.notifications.fromSeverity", { severity: t(`severity.${c.minSeverity}`) })}
                      {" · "}
                      {c.tenantSlug ? c.tenantSlug : t("settings.notifications.allTenants")}
                      {c.digest && (
                        <>
                          {" · "}
                          {t("settings.notifications.digestShort")}
                        </>
                      )}
                      {c.escalateAfterMinutes > 0 && (
                        <>
                          {" · "}
                          <span className="badge badge-warn">{t("settings.notifications.escalation.after", { time: minutesText(t, c.escalateAfterMinutes) })}</span>
                        </>
                      )}
                      {c.schedule && (
                        <>
                          {" · "}
                          {scheduleText(t, i18n.resolvedLanguage, c.schedule)}
                        </>
                      )}
                    </td>
                    <td className="small wrap">
                      {testResult?.id === c.id ? (
                        testResult.ok ? (
                          <span className="ok-text">{t("settings.notifications.testOk")}</span>
                        ) : (
                          <span className="error">{testResult.msg}</span>
                        )
                      ) : c.lastError && (!c.lastSuccessAt || (c.lastErrorAt ?? "") > c.lastSuccessAt) ? (
                        <span className="error" title={c.lastError}>
                          {t("settings.notifications.failed")}: {c.lastError}
                        </span>
                      ) : (
                        <span className="muted">{c.lastSuccessAt ? formatDateTime(undefined, c.lastSuccessAt) : "–"}</span>
                      )}
                    </td>
                    <td className="actions">
                      <button type="button" className="btn btn-small" onClick={() => void test(c)}>
                        {t("settings.notifications.test")}
                      </button>
                      <button type="button" className="btn btn-small" onClick={() => setEditing(c)}>
                        {t("common.edit")}
                      </button>
                      <button
                        type="button"
                        className="btn btn-small btn-danger"
                        onClick={() => {
                          if (window.confirm(t("settings.notifications.confirmDelete", { name: c.name }))) void list.run(() => api.deleteChannel(c.id)).then(load);
                        }}
                      >
                        {t("common.delete")}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {editing ? (
          <ChannelForm
            key={typeof editing === "string" ? editing : editing.id}
            initial={typeof editing === "string" ? undefined : editing}
            type={typeof editing === "string" ? editing : editing.type}
            tenants={tenants}
            meta={meta}
            onDone={() => {
              setEditing(undefined);
              load();
            }}
          />
        ) : (
          <div className="row add-row">
            <span className="field-label">{t("settings.notifications.add")}:</span>
            {TYPES.map((ty) => (
              <button key={ty} type="button" className="btn" onClick={() => setEditing(ty)}>
                {t(`channelTypes.${ty}`)}
              </button>
            ))}
          </div>
        )}
      </section>

      {settings && <GeneralSettings initial={settings} />}
      {meta?.bundledNtfy && <NtfyAppSetup meta={meta} />}
    </>
  );
}

function ChannelForm(props: { initial?: Channel; type: ChannelType; tenants: Tenant[]; meta?: Meta; onDone: () => void }) {
  const { t, i18n } = useTranslation();
  const init = props.initial;
  const cfg = (init?.config ?? {}) as Record<string, unknown>;
  const str = (k: string, d = "") => (typeof cfg[k] === "string" ? (cfg[k] as string) : d);

  const [name, setName] = useState(init?.name ?? t(`channelTypes.${props.type}`));
  const [enabled, setEnabled] = useState(init?.enabled ?? true);
  const [minSeverity, setMinSeverity] = useState<Severity>(init?.minSeverity ?? "warning");
  const [tenantId, setTenantId] = useState<number | null>(init?.tenantId ?? null);
  const [locale, setLocale] = useState(init?.locale ?? i18n.resolvedLanguage ?? "de");
  const [sendResolved, setSendResolved] = useState(init?.sendResolved ?? true);
  const [escalate, setEscalate] = useState(init?.escalateAfterMinutes ?? 0);
  const [schedule, setSchedule] = useState<Schedule | null>(init?.schedule ?? null);
  const [digest, setDigest] = useState(init?.digest ?? false);
  // type specific
  const [host, setHost] = useState(str("host"));
  const [port, setPort] = useState(String(cfg.port ?? 587));
  const [security, setSecurity] = useState(str("security", "starttls"));
  const [username, setUsername] = useState(str("username"));
  const [from, setFrom] = useState(str("from"));
  const [to, setTo] = useState(Array.isArray(cfg.to) ? (cfg.to as string[]).join(", ") : "");
  const [chatId, setChatId] = useState(str("chatId"));
  // webhook URL: a secret (write-only); the server only returns the masked urlHint
  const [url, setUrl] = useState("");
  const urlHint = str("urlHint");
  const [serverUrl, setServerUrl] = useState(str("serverUrl"));
  const [topic, setTopic] = useState(str("topic", props.meta?.ntfyTopicHint ?? "ironwatch-alerts"));
  const [bundled, setBundled] = useState(props.type === "ntfy" && !str("serverUrl") && !!props.meta?.bundledNtfy);
  const [secret, setSecret] = useState("");
  // ticket system: Zammad (token) or GLPI (user token + optional app token)
  const [system, setSystem] = useState(str("system", "zammad"));
  const [ticketUrl, setTicketUrl] = useState(str("url"));
  const [onResolve, setOnResolve] = useState(str("onResolve", "close"));
  const [group, setGroup] = useState(str("group"));
  const [customer, setCustomer] = useState(str("customer"));
  const [entityId, setEntityId] = useState(cfg.entityId ? String(cfg.entityId) : "");
  const [categoryId, setCategoryId] = useState(cfg.categoryId ? String(cfg.categoryId) : "");
  const [appToken, setAppToken] = useState("");
  const isTicket = props.type === "ticket";
  const save = useAction();

  const config = (): Record<string, unknown> => {
    switch (props.type) {
      case "email":
        return { host, port: Number(port), security, username, from, to: to.split(/[,;\s]+/).filter(Boolean) };
      case "telegram":
        return { chatId: chatId.trim() };
      case "ntfy":
        return { serverUrl: bundled ? "" : serverUrl.trim(), topic: topic.trim() };
      case "webhook":
        return {};
      case "ticket":
        return system === "zammad"
          ? { system, url: ticketUrl.trim(), onResolve, group: group.trim(), customer: customer.trim() }
          : { system, url: ticketUrl.trim(), onResolve, entityId: Number(entityId) || 0, categoryId: Number(categoryId) || 0 };
    }
  };
  const secretKey = { email: "password", telegram: "botToken", ntfy: "token", webhook: "authorization", ticket: system === "glpi" ? "userToken" : "token" }[props.type];
  const secretInput = (): Record<string, string> => {
    if (props.type === "webhook") return { url: url.trim(), [secretKey]: secret };
    if (props.type === "ticket" && system === "glpi") return { userToken: secret, appToken };
    return { [secretKey]: secret };
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const input: ChannelInput = {
      name, type: props.type, enabled, minSeverity, tenantId, locale, escalateAfterMinutes: escalate, schedule,
      // a ticket channel has no daily summary; the all-clear follows "on resolve"
      sendResolved: isTicket ? onResolve !== "none" : sendResolved,
      digest: isTicket ? false : digest,
      config: config(), secret: secretInput(),
    };
    const ok = await save.run(() => (init ? api.updateChannel(init.id, input) : api.createChannel(input)));
    if (ok) props.onDone();
  };

  const err = (f: string) => (save.field === f ? save.error : undefined);
  const secretHint = init?.hasSecret ? t("settings.notifications.secretKept") : undefined;

  return (
    <form className="form channel-form" onSubmit={submit}>
      <h3>{init ? t("settings.notifications.editTitle", { name: init.name }) : t("settings.notifications.newTitle", { type: t(`channelTypes.${props.type}`) })}</h3>
      {save.error && !save.field && <ErrorBanner text={save.error} />}
      <div className="form-grid">
        <Field label={t("settings.notifications.name")} error={err("name")}>
          <input required value={name} onChange={(e) => setName(e.target.value)} />
        </Field>

        {props.type === "email" && (
          <>
            <Field label={t("settings.notifications.email.host")} error={err("config.host")}>
              <input required value={host} onChange={(e) => setHost(e.target.value)} placeholder="smtp.example.com" />
            </Field>
            <Field label={t("settings.notifications.email.port")} error={err("config.port")}>
              <input required type="number" value={port} onChange={(e) => setPort(e.target.value)} />
            </Field>
            <Field label={t("settings.notifications.email.security")} error={err("config.security")}>
              <select value={security} onChange={(e) => setSecurity(e.target.value)}>
                <option value="starttls">STARTTLS (587)</option>
                <option value="tls">TLS (465)</option>
                <option value="none">{t("settings.notifications.email.none")}</option>
              </select>
            </Field>
            <Field label={t("settings.notifications.email.username")}>
              <input value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="off" />
            </Field>
            <Field label={t("settings.notifications.email.password")} hint={secretHint} error={err("secret.password")}>
              <input type="password" value={secret} onChange={(e) => setSecret(e.target.value)} autoComplete="new-password" />
            </Field>
            <Field label={t("settings.notifications.email.from")} error={err("config.from")}>
              <input required value={from} onChange={(e) => setFrom(e.target.value)} placeholder="monitoring@example.com" />
            </Field>
            <Field label={t("settings.notifications.email.to")} hint={t("settings.notifications.email.toHint")} error={err("config.to")}>
              <input required value={to} onChange={(e) => setTo(e.target.value)} placeholder="ops@example.com" />
            </Field>
          </>
        )}

        {props.type === "telegram" && (
          <>
            <Field label={t("settings.notifications.telegram.botToken")} hint={secretHint ?? t("settings.notifications.telegram.botTokenHint")} error={err("secret.botToken")}>
              <input type="password" value={secret} onChange={(e) => setSecret(e.target.value)} autoComplete="new-password" />
            </Field>
            <Field label={t("settings.notifications.telegram.chatId")} hint={t("settings.notifications.telegram.chatIdHint")} error={err("config.chatId")}>
              <input required value={chatId} onChange={(e) => setChatId(e.target.value)} placeholder="-1001234567890" />
            </Field>
          </>
        )}

        {props.type === "ntfy" && (
          <>
            {props.meta?.bundledNtfy && (
              <Field label={t("settings.notifications.ntfy.server")}>
                <select value={bundled ? "bundled" : "external"} onChange={(e) => setBundled(e.target.value === "bundled")}>
                  <option value="bundled">{t("settings.notifications.ntfy.bundled")}</option>
                  <option value="external">{t("settings.notifications.ntfy.external")}</option>
                </select>
              </Field>
            )}
            {!bundled && (
              <>
                <Field label={t("settings.notifications.ntfy.serverUrl")} error={err("config.serverUrl")}>
                  <input required type="url" value={serverUrl} onChange={(e) => setServerUrl(e.target.value)} placeholder="https://ntfy.example.com" />
                </Field>
                <Field label={t("settings.notifications.ntfy.token")} hint={secretHint} error={err("secret.token")}>
                  <input type="password" value={secret} onChange={(e) => setSecret(e.target.value)} autoComplete="new-password" />
                </Field>
              </>
            )}
            <Field
              label={t("settings.notifications.ntfy.topic")}
              hint={bundled ? t("settings.notifications.ntfy.topicHintBundled") : undefined}
              error={err("config.topic")}
            >
              <input required value={topic} onChange={(e) => setTopic(e.target.value)} />
            </Field>
          </>
        )}

        {props.type === "webhook" && (
          <>
            <Field
              label={t("settings.notifications.webhook.url")}
              hint={urlHint ? t("settings.notifications.webhook.urlKept", { hint: urlHint }) : t("settings.notifications.webhook.urlHint")}
              error={err("secret.url") ?? err("config.url")}
            >
              <input
                required={!urlHint}
                type="password"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder={urlHint || "https://"}
                autoComplete="off"
              />
            </Field>
            <Field
              label={t("settings.notifications.webhook.authorization")}
              hint={secretHint ?? t("settings.notifications.webhook.authorizationHint")}
              error={err("secret.authorization")}
            >
              <input type="password" value={secret} onChange={(e) => setSecret(e.target.value)} autoComplete="new-password" />
            </Field>
          </>
        )}

        {isTicket && (
          <>
            <Field label={t("settings.notifications.ticket.system")} error={err("config.system")}>
              <select value={system} onChange={(e) => setSystem(e.target.value)} disabled={!!init}>
                <option value="zammad">Zammad</option>
                <option value="glpi">GLPI</option>
              </select>
            </Field>
            <Field label={t("settings.notifications.ticket.url")} hint={t(`settings.notifications.ticket.urlHint.${system}`)} error={err("config.url")}>
              <input
                required
                type="url"
                value={ticketUrl}
                onChange={(e) => setTicketUrl(e.target.value)}
                placeholder={system === "glpi" ? "https://helpdesk.example.org/glpi" : "https://helpdesk.example.org"}
              />
            </Field>
            {system === "zammad" ? (
              <>
                <Field label={t("settings.notifications.ticket.token")} hint={secretHint ?? t("settings.notifications.ticket.tokenHint")} error={err("secret.token")}>
                  <input type="password" value={secret} onChange={(e) => setSecret(e.target.value)} autoComplete="new-password" />
                </Field>
                <Field label={t("settings.notifications.ticket.group")} error={err("config.group")}>
                  <input required value={group} onChange={(e) => setGroup(e.target.value)} placeholder="Users" />
                </Field>
                <Field label={t("settings.notifications.ticket.customer")} hint={t("settings.notifications.ticket.customerHint")} error={err("config.customer")}>
                  <input required type="email" value={customer} onChange={(e) => setCustomer(e.target.value)} placeholder="monitoring@example.org" />
                </Field>
              </>
            ) : (
              <>
                <Field label={t("settings.notifications.ticket.userToken")} hint={secretHint ?? t("settings.notifications.ticket.userTokenHint")} error={err("secret.userToken")}>
                  <input type="password" value={secret} onChange={(e) => setSecret(e.target.value)} autoComplete="new-password" />
                </Field>
                <Field label={t("settings.notifications.ticket.appToken")} hint={secretHint ?? t("settings.notifications.ticket.appTokenHint")} error={err("secret.appToken")}>
                  <input type="password" value={appToken} onChange={(e) => setAppToken(e.target.value)} autoComplete="new-password" />
                </Field>
                <Field label={t("settings.notifications.ticket.entityId")} hint={t("settings.notifications.ticket.idHint")} error={err("config.entityId")}>
                  <input type="number" min={0} value={entityId} onChange={(e) => setEntityId(e.target.value)} />
                </Field>
                <Field label={t("settings.notifications.ticket.categoryId")} hint={t("settings.notifications.ticket.idHint")} error={err("config.categoryId")}>
                  <input type="number" min={0} value={categoryId} onChange={(e) => setCategoryId(e.target.value)} />
                </Field>
              </>
            )}
            <Field label={t("settings.notifications.ticket.onResolve")} error={err("config.onResolve")}>
              <select value={onResolve} onChange={(e) => setOnResolve(e.target.value)}>
                <option value="close">{t("settings.notifications.ticket.resolveClose")}</option>
                <option value="note">{t("settings.notifications.ticket.resolveNote")}</option>
                <option value="none">{t("settings.notifications.ticket.resolveNone")}</option>
              </select>
            </Field>
          </>
        )}

        <Field label={t("settings.notifications.minSeverity")} error={err("minSeverity")}>
          <select value={minSeverity} onChange={(e) => setMinSeverity(e.target.value as Severity)}>
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {t("settings.notifications.fromSeverity", { severity: t(`severity.${s}`) })}
              </option>
            ))}
          </select>
        </Field>
        <Field label={t("hosts.col.tenant")} error={err("tenantId")}>
          <select value={tenantId ?? ""} onChange={(e) => setTenantId(e.target.value ? Number(e.target.value) : null)}>
            <option value="">{t("settings.notifications.allTenants")}</option>
            {props.tenants.map((tn) => (
              <option key={tn.id} value={tn.id}>
                {tn.name}
              </option>
            ))}
          </select>
        </Field>
        <Field label={t("settings.notifications.language")} error={err("locale")}>
          <select value={locale} onChange={(e) => setLocale(e.target.value)}>
            {LANGUAGES.map((l) => (
              <option key={l.code} value={l.code}>
                {l.label}
              </option>
            ))}
          </select>
        </Field>
        <Field label={t("settings.notifications.escalation.label")} hint={t("settings.notifications.escalation.hint")} error={err("escalateAfterMinutes")}>
          <select value={escalate} onChange={(e) => setEscalate(Number(e.target.value))}>
            {[...new Set([...ESCALATE, escalate])]
              .sort((a, b) => a - b)
              .map((m) => (
                <option key={m} value={m}>
                  {m === 0 ? t("settings.notifications.escalation.immediately") : t("settings.notifications.escalation.after", { time: minutesText(t, m) })}
                </option>
              ))}
          </select>
        </Field>
        <Field label={t("settings.notifications.schedule.label")} hint={t("settings.notifications.schedule.hint")} error={err("schedule")}>
          <select value={schedule ? "on" : "always"} onChange={(e) => setSchedule(e.target.value === "on" ? { days: [1, 2, 3, 4, 5], from: "18:00", to: "08:00" } : null)}>
            <option value="always">{t("settings.notifications.schedule.always")}</option>
            <option value="on">{t("settings.notifications.schedule.limited")}</option>
          </select>
        </Field>
      </div>
      {schedule && (
        <fieldset className="schedule">
          <legend>{t("settings.notifications.schedule.legend")}</legend>
          <div className="row">
            {DAYS.map((d) => (
              <label key={d} className="check">
                <input
                  type="checkbox"
                  checked={schedule.days.length === 0 || schedule.days.includes(d)}
                  onChange={(e) => {
                    const cur = schedule.days.length === 0 ? DAYS : schedule.days;
                    const days = e.target.checked ? [...cur, d].sort((a, b) => a - b) : cur.filter((x) => x !== d);
                    setSchedule({ ...schedule, days: days.length === 7 ? [] : days });
                  }}
                />
                {weekday(i18n.resolvedLanguage, d)}
              </label>
            ))}
          </div>
          <div className="row">
            <label className="check">
              {t("settings.notifications.schedule.from")}
              <input type="time" required value={schedule.from} onChange={(e) => setSchedule({ ...schedule, from: e.target.value })} />
            </label>
            <label className="check">
              {t("settings.notifications.schedule.to")}
              <input type="time" required value={schedule.to} onChange={(e) => setSchedule({ ...schedule, to: e.target.value })} />
            </label>
          </div>
          <p className="muted small">{t("settings.notifications.schedule.explain")}</p>
        </fieldset>
      )}
      {isTicket ? (
        <p className="muted small">{t("settings.notifications.ticket.explain")}</p>
      ) : (
        <>
          <label className="check">
            <input type="checkbox" checked={sendResolved} onChange={(e) => setSendResolved(e.target.checked)} />
            {t("settings.notifications.sendResolved")}
          </label>
          <label className="check" title={t("settings.notifications.digestHint")}>
            <input type="checkbox" checked={digest} onChange={(e) => setDigest(e.target.checked)} />
            {t("settings.notifications.digest")}
          </label>
        </>
      )}
      <label className="check">
        <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
        {t("settings.notifications.enabled")}
      </label>
      <div className="row">
        <button className="btn btn-primary" disabled={save.busy}>
          {t("common.save")}
        </button>
        <button type="button" className="btn" onClick={props.onDone}>
          {t("common.cancel")}
        </button>
      </div>
    </form>
  );
}

function GeneralSettings({ initial }: { initial: NotificationSettings }) {
  const { t } = useTranslation();
  const [s, setS] = useState(initial);
  const [saved, setSaved] = useState(false);
  const save = useAction();
  const set = (patch: Partial<NotificationSettings>) => {
    setSaved(false);
    setS({ ...s, ...patch });
  };
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const r = await save.run(() => api.saveNotificationSettings(s));
    if (r) {
      setS(r.settings);
      setSaved(true);
    }
  };
  const err = (f: string) => (save.field === f ? save.error : undefined);
  return (
    <section className="card">
      <h2>{t("settings.notifications.general")}</h2>
      <form className="form" onSubmit={submit}>
        {save.error && !save.field && <ErrorBanner text={save.error} />}
        {saved && <div className="banner-ok">{t("common.saved")}</div>}
        <Field label={t("settings.notifications.baseUrl")} hint={t("settings.notifications.baseUrlHint")} error={err("baseUrl")}>
          <div className="color-row">
            <input type="url" value={s.baseUrl} onChange={(e) => set({ baseUrl: e.target.value })} placeholder="https://monitoring.example.com" />
            <button type="button" className="btn btn-small" onClick={() => set({ baseUrl: publicURL() })}>
              {t("settings.notifications.useCurrent")}
            </button>
          </div>
        </Field>
        <Field label={t("settings.notifications.repeat")} error={err("repeatMinutes")}>
          <select value={s.repeatMinutes} onChange={(e) => set({ repeatMinutes: Number(e.target.value) })}>
            {REPEAT.map((m) => (
              <option key={m} value={m}>
                {m === 0 ? t("settings.notifications.repeatNever") : m < 60 ? t("settings.notifications.everyMin", { n: m }) : t("settings.notifications.everyHours", { n: m / 60 })}
              </option>
            ))}
          </select>
        </Field>
        <Field label={t("settings.notifications.repeatSeverity")} hint={t("settings.notifications.repeatSeverityHint")} error={err("repeatSeverity")}>
          <select value={s.repeatSeverity} onChange={(e) => set({ repeatSeverity: e.target.value as Severity })}>
            {(["critical", "warning", "info"] as const).map((v) => (
              <option key={v} value={v}>
                {t(`settings.notifications.repeatFrom.${v}`)}
              </option>
            ))}
          </select>
        </Field>
        <label className="check" title={t("settings.notifications.incidentsHint")}>
          <input type="checkbox" checked={s.incidents} onChange={(e) => set({ incidents: e.target.checked })} />
          {t("settings.notifications.incidents")}
        </label>
        {s.incidents && (
          <Field label={t("settings.notifications.incidentWindow")} hint={t("settings.notifications.incidentWindowHint")} error={err("incidentWindowMinutes")}>
            <input type="number" min={1} max={60} required value={s.incidentWindowMinutes} onChange={(e) => set({ incidentWindowMinutes: Number(e.target.value) })} />
          </Field>
        )}
        <Field label={t("settings.notifications.digestTime")} hint={t("settings.notifications.digestTimeHint")} error={err("digestTime")}>
          <input type="time" required value={s.digestTime} onChange={(e) => set({ digestTime: e.target.value })} />
        </Field>
        <Field label={t("settings.notifications.timezone")} error={err("timezone")}>
          <input list="zones" value={s.timezone} onChange={(e) => set({ timezone: e.target.value })} />
          <datalist id="zones">
            {ZONES.map((z) => (
              <option key={z} value={z} />
            ))}
          </datalist>
        </Field>
        <button className="btn btn-primary" disabled={save.busy}>
          {t("common.save")}
        </button>
      </form>
    </section>
  );
}

function NtfyAppSetup({ meta }: { meta: Meta }) {
  const { t } = useTranslation();
  const [creds, setCreds] = useState<{ username: string; password: string }>();
  const reveal = useAction();
  const server = meta.ntfyPublicUrl || `http://${window.location.hostname}:${meta.ntfyPort}`;
  return (
    <section className="card">
      <h2>{t("settings.notifications.app.title")}</h2>
      <ol className="steps">
        <li>{t("settings.notifications.app.step1")}</li>
        <li>
          {t("settings.notifications.app.step2")} <code>{server}</code>
        </li>
        <li>
          {t("settings.notifications.app.step3")} <code>{meta.ntfyTopicHint}</code>
        </li>
        <li>{t("settings.notifications.app.step4")}</li>
      </ol>
      <ErrorBanner text={reveal.error} />
      {creds ? (
        <SecretCallout title={t("settings.notifications.app.login", { user: creds.username })} value={creds.password} onClose={() => setCreds(undefined)} />
      ) : (
        <button type="button" className="btn" onClick={() => void reveal.run(async () => setCreds(await api.ntfyApp()))}>
          {t("settings.integrations.showCredentials")}
        </button>
      )}
      <p className="muted small">{t("settings.notifications.app.iosNote")}</p>
    </section>
  );
}
