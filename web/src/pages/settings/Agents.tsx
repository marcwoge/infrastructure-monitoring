// SPDX-License-Identifier: AGPL-3.0-only
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { api, type Agent, type ModuleType, type Profile, type ProfileModule, type Tenant } from "../../api";
import { DiscoveryCard } from "../../components/Discovery";
import { InstallCommands } from "../../components/InstallCommands";
import { ErrorBanner, Field, formatDateTime, useAction } from "../../ui";

const MODULES: ModuleType[] = ["logfiles", "iis", "mssql", "mysql", "postgres", "redis", "mongodb", "apache", "nginx", "haproxy", "traefik", "caddy", "diskhealth", "imagescan", "adds", "windns", "windhcp", "hyperv"];
/** modules of the whole system, without an instance to name */
const NO_LABEL: ModuleType[] = ["diskhealth", "imagescan", "adds", "windns", "windhcp", "hyperv"];
const NEEDS_DSN: ModuleType[] = ["mssql", "mysql", "postgres", "redis", "mongodb", "prometheus"];
/** web servers: log files with access statistics, an optional status URL */
const WEB: ModuleType[] = ["apache", "nginx"];
/** reverse proxies: their own metrics endpoint, an optional URL (empty = the default from the manual) */
const PROXY: ModuleType[] = ["haproxy", "traefik", "caddy"];
const DEFAULT_PATHS: Partial<Record<ModuleType, string>> = { apache: "/var/log/apache2/*.log", nginx: "/var/log/nginx/*.log" };

export function AgentsSettings() {
  const { t, i18n } = useTranslation();
  const [agents, setAgents] = useState<Agent[]>([]);
  const [profiles, setProfiles] = useState<Profile[]>([]);
  const [tenants, setTenants] = useState<Tenant[]>([]);
  const [editing, setEditing] = useState<Profile | "new">();
  const [requireKey, setRequireKey] = useState<boolean>();
  const list = useAction();
  const keys = useAction();

  const load = useCallback(() => {
    void list.run(async () => {
      const [a, p, tn, k] = await Promise.all([api.agents(), api.profiles(), api.tenants(), api.agentKeySettings()]);
      setAgents(a.agents);
      setProfiles(p.profiles);
      setTenants(tn.tenants);
      setRequireKey(k.requireKey);
    });
  }, []);
  // agents of tenants (the central collector authenticates differently) bound without agent key
  const keyless = agents.filter((a) => a.tenant !== "platform" && a.bound && !a.hasKey);
  useEffect(load, [load]);

  const tenantName = (id: number | null) => (id === null ? t("settings.notifications.allTenants") : tenants.find((x) => x.id === id)?.name ?? "?");

  return (
    <>
      <DiscoveryCard key={agents.map((a) => a.id + ":" + (a.suggestions?.length ?? 0)).join()} />
      <section className="card">
        <h2>{t("settings.agents.title")}</h2>
        <p className="muted small">{t("settings.agents.intro")}</p>
        <ErrorBanner text={list.error} />
        {agents.length === 0 ? (
          <p className="muted">{t("settings.agents.none")}</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t("hosts.col.status")}</th>
                  <th>{t("settings.agents.name")}</th>
                  <th>{t("settings.agents.kind")}</th>
                  <th>{t("hosts.col.tenant")}</th>
                  <th>{t("hosts.col.site")}</th>
                  <th>{t("settings.agents.config")}</th>
                  <th>{t("settings.agents.binding")}</th>
                  <th>{t("settings.agents.lastContact")}</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {agents.map((a) => (
                  <tr key={a.id}>
                    <td>
                      <span className={`badge ${a.online ? "badge-up" : "badge-down"}`}>{a.online ? t("hosts.online") : t("hosts.offline")}</span>
                    </td>
                    <td className="strong">{a.agentId}</td>
                    <td className="small">
                      {t(`settings.agents.kinds.${a.tenant === "platform" ? "central" : a.kind}`)}
                      {a.kind === "server" && ` · ${t(`hosts.os.${a.os}`, { defaultValue: a.os })}`}
                    </td>
                    <td>{a.tenant === "platform" ? t("alerts.platform") : a.tenant}</td>
                    <td>{a.site || "–"}</td>
                    <td className="small wrap">
                      {a.configStatus === "failed" ? (
                        <span className="error" title={a.configError ?? ""}>
                          {t("settings.agents.configFailed")}: {a.configError}
                        </span>
                      ) : a.configStatus === "applied" || a.configStatus === "delivered" ? (
                        <span className="ok-text">{t("settings.agents.configApplied")}</span>
                      ) : (
                        <span className="muted">{t("settings.agents.configPending")}</span>
                      )}
                    </td>
                    <td className="small">
                      {a.tenant === "platform" ? (
                        "–"
                      ) : !a.bound ? (
                        <span className="muted" title={t("settings.agents.bindingReleasedHint")}>
                          {t("settings.agents.bindingReleased")}
                        </span>
                      ) : a.hasKey ? (
                        <span className="ok-text" title={t("settings.agents.bindingKeyHint", { time: formatDateTime(i18n.resolvedLanguage, a.keyIssuedAt) })}>
                          {t("settings.agents.bindingKey")}
                        </span>
                      ) : (
                        <span className="warn-text" title={t("settings.agents.bindingNoKeyHint")}>
                          {t("settings.agents.bindingNoKey")}
                        </span>
                      )}
                    </td>
                    <td className="num">{formatDateTime(i18n.resolvedLanguage, a.lastContact)}</td>
                    <td className="actions">
                      {a.tenant !== "platform" && a.bound && (
                        <button
                          type="button"
                          className="btn btn-small"
                          onClick={() => {
                            if (window.confirm(t("settings.agents.confirmResetBinding", { name: a.agentId })))
                              void list.run(() => api.resetAgentBinding(a.id)).then(load);
                          }}
                        >
                          {t("settings.agents.resetBinding")}
                        </button>
                      )}
                      {!a.online && a.tenant !== "platform" && (
                        <button
                          type="button"
                          className="btn btn-small btn-danger"
                          onClick={() => {
                            if (window.confirm(t("settings.agents.confirmDelete", { name: a.agentId }))) void list.run(() => api.deleteAgent(a.id)).then(load);
                          }}
                        >
                          {t("hosts.remove")}
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="card">
        <h2>{t("settings.agents.keysTitle")}</h2>
        <p className="muted small">{t("settings.agents.keysIntro")}</p>
        <ErrorBanner text={keys.error} />
        {requireKey !== undefined && (
          <div className="form">
            <label className="check">
              <input
                type="checkbox"
                checked={requireKey}
                disabled={keys.busy}
                onChange={(e) => {
                  const on = e.target.checked;
                  void keys.run(() => api.putAgentKeySettings(on)).then((r) => r && setRequireKey(r.requireKey));
                }}
              />
              {t("settings.agents.requireKey")}
            </label>
            <p className="muted small">{t("settings.agents.requireKeyHint")}</p>
            {keyless.length > 0 ? (
              <p className="warn-text small">
                {t("settings.agents.noKeyCount", { count: keyless.length, names: keyless.map((a) => `${a.agentId} (${a.tenant})`).join(", ") })}
              </p>
            ) : (
              agents.length > 0 && <p className="ok-text small">{t("settings.agents.allKeyed")}</p>
            )}
          </div>
        )}
      </section>

      <section className="card">
        <h2>{t("settings.agents.installTitle")}</h2>
        <p className="muted small">{t("settings.agents.installIntro")}</p>
        <InstallCommands kinds={["linux", "windows"]} />
      </section>

      <section className="card">
        <h2>{t("settings.profiles.title")}</h2>
        <p className="muted small">{t("settings.profiles.intro")}</p>
        {profiles.length > 0 && (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t("settings.notifications.name")}</th>
                  <th>{t("settings.profiles.appliesTo")}</th>
                  <th>{t("settings.profiles.modules")}</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {profiles.map((p) => (
                  <tr key={p.id} className={p.enabled ? undefined : "row-muted"}>
                    <td className="strong">{p.name}</td>
                    <td className="small wrap">
                      {[tenantName(p.tenantId), p.os ? t(`hosts.os.${p.os}`) : t("settings.profiles.allOS"), p.site || null, p.hosts.length ? p.hosts.join(", ") : null]
                        .filter(Boolean)
                        .join(" · ")}
                    </td>
                    <td className="small wrap">{p.modules.map((m) => t(`modules.${m.type}.name`) + (m.label ? ` (${m.label})` : "")).join(", ")}</td>
                    <td className="actions">
                      <button type="button" className="btn btn-small" onClick={() => setEditing(p)}>
                        {t("common.edit")}
                      </button>
                      <button
                        type="button"
                        className="btn btn-small btn-danger"
                        onClick={() => {
                          if (window.confirm(t("settings.profiles.confirmDelete", { name: p.name }))) void list.run(() => api.deleteProfile(p.id)).then(load);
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
          <ProfileForm
            key={editing === "new" ? "new" : editing.id}
            initial={editing === "new" ? undefined : editing}
            tenants={tenants}
            onDone={() => {
              setEditing(undefined);
              load();
            }}
          />
        ) : (
          <div className="row add-row">
            <button type="button" className="btn" onClick={() => setEditing("new")}>
              {t("settings.profiles.add")}
            </button>
          </div>
        )}
      </section>
    </>
  );
}

function ProfileForm({ initial, tenants, onDone }: { initial?: Profile; tenants: Tenant[]; onDone: () => void }) {
  const { t } = useTranslation();
  const [name, setName] = useState(initial?.name ?? "");
  const [tenantId, setTenantId] = useState<number | null>(initial?.tenantId ?? null);
  const [os, setOs] = useState<Profile["os"]>(initial?.os ?? "");
  const [site, setSite] = useState(initial?.site ?? "");
  const [hosts, setHosts] = useState((initial?.hosts ?? []).join(", "));
  const [enabled, setEnabled] = useState(initial?.enabled ?? true);
  const [modules, setModules] = useState<(ProfileModule & { pathsText?: string; dsn?: string })[]>(
    (initial?.modules ?? []).map((m) => ({ ...m, pathsText: (m.paths ?? []).join("\n"), dsn: "" })),
  );
  const save = useAction();

  const setModule = (i: number, patch: Partial<(typeof modules)[number]>) => setModules((ms) => ms.map((m, j) => (j === i ? { ...m, ...patch } : m)));
  const err = (f: string) => (save.field === f ? save.error : undefined);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const ok = await save.run(() =>
      api.saveProfile(initial?.id, {
        name,
        tenantId,
        os,
        site: site.trim(),
        hosts: hosts.split(/[,\s]+/).filter(Boolean),
        enabled,
        modules: modules.map((m) => ({
          key: m.key,
          type: m.type,
          label: m.label ?? "",
          paths: (m.pathsText ?? "").split("\n").map((p) => p.trim()).filter(Boolean),
          secret: { dsn: m.dsn ?? "" },
        })),
      }),
    );
    if (ok) onDone();
  };

  return (
    <form className="form channel-form" onSubmit={submit}>
      <h3>{initial ? t("settings.profiles.editTitle", { name: initial.name }) : t("settings.profiles.newTitle")}</h3>
      {save.error && !save.field && <ErrorBanner text={save.error} />}
      <div className="form-grid">
        <Field label={t("settings.notifications.name")} error={err("name")}>
          <input required value={name} onChange={(e) => setName(e.target.value)} placeholder={t("settings.profiles.namePlaceholder")} />
        </Field>
        <Field label={t("hosts.col.tenant")} error={err("tenantId")}>
          <select value={tenantId ?? ""} onChange={(e) => setTenantId(e.target.value ? Number(e.target.value) : null)}>
            <option value="">{t("settings.notifications.allTenants")}</option>
            {tenants.map((tn) => (
              <option key={tn.id} value={tn.id}>
                {tn.name}
              </option>
            ))}
          </select>
        </Field>
        <Field label={t("hosts.col.os")} error={err("os")}>
          <select value={os} onChange={(e) => setOs(e.target.value as Profile["os"])}>
            <option value="">{t("settings.profiles.allOS")}</option>
            <option value="linux">Linux</option>
            <option value="windows">Windows</option>
          </select>
        </Field>
        <Field label={t("hosts.col.site")} hint={t("settings.profiles.optional")} error={err("site")}>
          <input value={site} onChange={(e) => setSite(e.target.value)} />
        </Field>
        <Field label={t("settings.profiles.hosts")} hint={t("settings.profiles.hostsHint")} error={err("hosts")}>
          <input value={hosts} onChange={(e) => setHosts(e.target.value)} placeholder="srv-db-01, srv-db-02" />
        </Field>
      </div>

      <div className="module-list">
        {modules.map((m, i) => (
          <div key={m.key ?? `new-${i}`} className="module">
            <div className="module-head">
              <span className="strong">{t(`modules.${m.type}.name`)}</span>
              <span className="muted small">{t(`modules.${m.type}.desc`)}</span>
              <button type="button" className="btn btn-small btn-danger" onClick={() => setModules((ms) => ms.filter((_, j) => j !== i))}>
                {t("common.delete")}
              </button>
            </div>
            <div className="form-grid">
              {m.type !== "iis" && !NO_LABEL.includes(m.type) && (
                <Field label={t("settings.profiles.label")} hint={t("settings.profiles.labelHint")} error={err(`modules.${i}.label`)}>
                  <input value={m.label ?? ""} onChange={(e) => setModule(i, { label: e.target.value })} />
                </Field>
              )}
              {m.type === "imagescan" && (
                <Field label={t("modules.imagescan.hoursLabel")} hint={t("modules.imagescan.hoursHint")} error={err(`modules.${i}.scanHours`)}>
                  <input
                    type="number"
                    min={1}
                    max={168}
                    value={m.scanHours || ""}
                    placeholder="24"
                    onChange={(e) => setModule(i, { scanHours: e.target.value ? Number(e.target.value) : 0 })}
                  />
                </Field>
              )}
              {(m.type === "logfiles" || WEB.includes(m.type)) && (
                <Field
                  label={t("settings.profiles.paths")}
                  hint={WEB.includes(m.type) ? t(`modules.${m.type}.pathsHint`) : t("settings.profiles.pathsHint")}
                  error={err(`modules.${i}.paths`)}
                >
                  <textarea rows={3} value={m.pathsText ?? ""} onChange={(e) => setModule(i, { pathsText: e.target.value })} placeholder={"/opt/app/logs/*.log\nC:\\App\\Logs\\*.log"} />
                </Field>
              )}
              {(WEB.includes(m.type) || PROXY.includes(m.type)) && (
                <Field
                  label={t(`modules.${m.type}.dsnLabel`)}
                  hint={m.hasSecret ? t("settings.notifications.secretKept") : t(`modules.${m.type}.dsnHint`)}
                  error={err(`modules.${i}.dsn`)}
                >
                  <input type="password" value={m.dsn ?? ""} onChange={(e) => setModule(i, { dsn: e.target.value })} autoComplete="new-password" />
                </Field>
              )}
              {NEEDS_DSN.includes(m.type) && (
                <Field
                  label={t("settings.profiles.dsn")}
                  hint={m.hasSecret ? t("settings.notifications.secretKept") : t(`modules.${m.type}.dsnHint`)}
                  error={err(`modules.${i}.dsn`)}
                >
                  <input type="password" value={m.dsn ?? ""} onChange={(e) => setModule(i, { dsn: e.target.value })} autoComplete="new-password" />
                </Field>
              )}
            </div>
          </div>
        ))}
        {err("modules") && <span className="field-error">{err("modules")}</span>}
        <div className="row add-row">
          <span className="field-label">{t("settings.profiles.addModule")}:</span>
          {MODULES.map((ty) => (
            <button key={ty} type="button" className="btn btn-small" onClick={() => setModules((ms) => [...ms, { type: ty, label: "", pathsText: DEFAULT_PATHS[ty] ?? "", dsn: "" }])}>
              {t(`modules.${ty}.name`)}
            </button>
          ))}
        </div>
      </div>

      <label className="check">
        <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
        {t("settings.profiles.enabled")}
      </label>
      <div className="row">
        <button className="btn btn-primary" disabled={save.busy}>
          {t("common.save")}
        </button>
        <button type="button" className="btn" onClick={onDone}>
          {t("common.cancel")}
        </button>
      </div>
    </form>
  );
}
