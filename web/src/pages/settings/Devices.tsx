// SPDX-License-Identifier: AGPL-3.0-only
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { api, type Agent, type Check, type Device, type SyslogSettings, type Tenant } from "../../api";
import { InstallCommands } from "../../components/InstallCommands";
import { UnknownSenders, type DeviceDraft } from "../../components/UnknownSenders";
import { splitRoute } from "../../router";
import { ErrorBanner, Field, useAction } from "../../ui";

// Modules of the SNMP exporter's built-in configuration.
const SNMP_MODULES = ["system", "if_mib", "apcups", "printer_mib", "synology", "mikrotik", "ubiquiti_unifi", "paloalto_fw", "cisco_wlc"];

export function DevicesSettings() {
  const { t } = useTranslation();
  const [devices, setDevices] = useState<Device[]>([]);
  const [checks, setChecks] = useState<Check[]>([]);
  const [tenants, setTenants] = useState<Tenant[]>([]);
  const [collectors, setCollectors] = useState<Agent[]>([]);
  const [editDevice, setEditDevice] = useState<Device | "new">();
  const [editCheck, setEditCheck] = useState<Check | "new">();
  // "add as device" from the unknown syslog senders (here or via a link from the log section)
  const [draft, setDraft] = useState<DeviceDraft | undefined>(() => draftFromUrl());
  // "monitor" from the network discovery: a ping, port or web check pre-filled
  const [checkDraft, setCheckDraft] = useState<CheckDraft | undefined>(() => checkDraftFromUrl());
  const list = useAction();

  useEffect(() => {
    if (draft) setEditDevice("new");
  }, [draft]);
  useEffect(() => {
    if (checkDraft) setEditCheck("new");
  }, [checkDraft]);

  const load = useCallback(() => {
    void list.run(async () => {
      const [d, c, tn, a] = await Promise.all([api.devices(), api.checks(), api.tenants(), api.agents()]);
      setDevices(d.devices);
      setChecks(c.checks);
      setTenants(tn.tenants);
      setCollectors(a.agents.filter((x) => x.kind === "collector" && x.tenant !== "platform"));
    });
  }, []);
  useEffect(load, [load]);

  const collectorName = (c: string) => c || t("settings.devices.central");
  const done = (set: (v: undefined) => void) => () => {
    set(undefined);
    if ((draft || checkDraft) && window.location.hash.includes("?")) history.replaceState(null, "", "#/settings/devices"); // no form again on reload
    setDraft(undefined);
    setCheckDraft(undefined);
    load();
  };
  const addFromSender = (d: DeviceDraft) => {
    setEditDevice(undefined); // remount the form with the new values
    setDraft(d);
    window.setTimeout(() => document.getElementById("device-form")?.scrollIntoView({ behavior: "smooth", block: "start" }), 0);
  };

  if (tenants.length === 0 && !list.busy) {
    return (
      <section className="card">
        <h2>{t("settings.devices.title")}</h2>
        <p className="muted">{t("settings.tokens.needTenant")}</p>
      </section>
    );
  }

  return (
    <>
      <section className="card">
        <h2>{t("settings.checks.title")}</h2>
        <p className="muted small">{t("settings.checks.intro")}</p>
        <ErrorBanner text={list.error} />
        {checks.length > 0 && (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t("settings.notifications.name")}</th>
                  <th>{t("settings.notifications.type")}</th>
                  <th>{t("settings.checks.target")}</th>
                  <th>{t("hosts.col.tenant")}</th>
                  <th>{t("settings.devices.collector")}</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {checks.map((c) => (
                  <tr key={c.id} className={c.enabled ? undefined : "row-muted"}>
                    <td className="strong">{c.name}</td>
                    <td>{t(`settings.checks.types.${c.type}`)}</td>
                    <td className="wrap small">{c.target}</td>
                    <td>{c.tenantSlug}</td>
                    <td className="small">{collectorName(c.collector)}</td>
                    <td className="actions">
                      <button type="button" className="btn btn-small" onClick={() => setEditCheck(c)}>
                        {t("common.edit")}
                      </button>
                      <button
                        type="button"
                        className="btn btn-small btn-danger"
                        onClick={() => {
                          if (window.confirm(t("settings.checks.confirmDelete", { name: c.name }))) void list.run(() => api.deleteCheck(c.id)).then(load);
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
        {editCheck ? (
          <CheckForm
            key={editCheck === "new" ? "new" : editCheck.id}
            initial={editCheck === "new" ? undefined : editCheck}
            draft={editCheck === "new" ? checkDraft : undefined}
            tenants={tenants}
            collectors={collectors}
            onDone={done(setEditCheck)}
          />
        ) : (
          <div className="row add-row">
            <button type="button" className="btn" onClick={() => setEditCheck("new")}>
              {t("settings.checks.add")}
            </button>
          </div>
        )}
      </section>

      <section className="card">
        <h2>{t("settings.devices.title")}</h2>
        <p className="muted small">{t("settings.devices.intro")}</p>
        {devices.length > 0 && (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t("settings.notifications.name")}</th>
                  <th>{t("settings.devices.address")}</th>
                  <th>{t("settings.devices.modules")}</th>
                  <th>{t("hosts.col.tenant")}</th>
                  <th>{t("settings.devices.collector")}</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {devices.map((d) => (
                  <tr key={d.id} className={d.enabled ? undefined : "row-muted"}>
                    <td className="strong">{d.name}</td>
                    <td className="num">{d.address}</td>
                    <td className="small wrap">
                      {d.modules} · SNMP v{d.snmpVersion}
                    </td>
                    <td>{d.tenantSlug}</td>
                    <td className="small">{collectorName(d.collector)}</td>
                    <td className="actions">
                      <button type="button" className="btn btn-small" onClick={() => setEditDevice(d)}>
                        {t("common.edit")}
                      </button>
                      <button
                        type="button"
                        className="btn btn-small btn-danger"
                        onClick={() => {
                          if (window.confirm(t("settings.devices.confirmDelete", { name: d.name }))) void list.run(() => api.deleteDevice(d.id)).then(load);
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
        {editDevice ? (
          <DeviceForm
            key={editDevice === "new" ? `new-${tenants.length}` : editDevice.id}
            initial={editDevice === "new" ? undefined : editDevice}
            draft={editDevice === "new" ? draft : undefined}
            tenants={tenants}
            collectors={collectors}
            onDone={done(setEditDevice)}
          />
        ) : (
          <div className="row add-row">
            <button type="button" className="btn" onClick={() => setEditDevice("new")}>
              {t("settings.devices.add")}
            </button>
          </div>
        )}
      </section>

      <SyslogSection tenants={tenants} onAdd={addFromSender} />

      <section className="card">
        <h2>{t("settings.devices.collectorTitle")}</h2>
        <p className="muted small">{t("settings.devices.collectorIntro")}</p>
        <InstallCommands kinds={["collector"]} />
      </section>
    </>
  );
}

/** Values for the device form from the URL (#/settings/devices?add=1&name=…&address=…&collector=…&tenant=…). */
function draftFromUrl(): DeviceDraft | undefined {
  const { params } = splitRoute(window.location.hash.replace(/^#/, ""));
  if (params.get("add") !== "1") return undefined;
  return { name: params.get("name") ?? "", address: params.get("address") ?? "", collector: params.get("collector") ?? "", tenant: params.get("tenant") ?? "" };
}

type CheckDraft = { name: string; type: Check["type"]; target: string; collector: string; tenant: string };

/** Values for the check form from the URL (#/settings/devices?add=check&name=…&type=…&target=…&collector=…&tenant=…). */
function checkDraftFromUrl(): CheckDraft | undefined {
  const { params } = splitRoute(window.location.hash.replace(/^#/, ""));
  if (params.get("add") !== "check") return undefined;
  const type = params.get("type");
  return {
    name: params.get("name") ?? "",
    type: type === "tcp" || type === "icmp" ? type : "http",
    target: params.get("target") ?? "",
    collector: params.get("collector") ?? "",
    tenant: params.get("tenant") ?? "",
  };
}

/** Default tenant for unknown syslog senders and the list of those senders. */
function SyslogSection({ tenants, onAdd }: { tenants: Tenant[]; onAdd: (d: DeviceDraft) => void }) {
  const { t } = useTranslation();
  const [settings, setSettings] = useState<SyslogSettings>();
  const save = useAction();
  useEffect(() => {
    void save.run(async () => setSettings(await api.syslogSettings()));
  }, []);
  const change = (v: string) => {
    const tenantId = v === "" ? null : Number(v);
    void save.run(async () => {
      await api.putSyslogSettings(tenantId);
      setSettings((s) => (s ? { ...s, centralTenantId: tenantId } : s));
    });
  };
  return (
    <section className="card">
      <h2>{t("unknownSenders.title")}</h2>
      <p className="muted small">{t("unknownSenders.intro")}</p>
      <ErrorBanner text={save.error} />
      {settings && (
        <div className="form-grid">
          <Field label={t("unknownSenders.defaultCentral")} hint={t("unknownSenders.defaultCentralHint")}>
            <select value={settings.centralTenantId ?? ""} disabled={save.busy} onChange={(e) => change(e.target.value)}>
              <option value="">{t("unknownSenders.noTenantOption")}</option>
              {tenants.map((tn) => (
                <option key={tn.id} value={tn.id}>
                  {tn.name}
                </option>
              ))}
            </select>
          </Field>
        </div>
      )}
      {settings && settings.siteCollectors.length > 0 && (
        <>
          <p className="muted small">{t("unknownSenders.siteHint")}</p>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t("settings.devices.collector")}</th>
                  <th>{t("unknownSenders.defaultTenant")}</th>
                </tr>
              </thead>
              <tbody>
                {settings.siteCollectors.map((c) => (
                  <tr key={c.tenant + "/" + c.collector}>
                    <td>
                      {c.collector}
                      {c.site ? ` (${c.site})` : ""}
                    </td>
                    <td>{c.tenant}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
      <h3>{t("unknownSenders.listTitle")}</h3>
      <UnknownSenders onAdd={onAdd} />
    </section>
  );
}

function CollectorSelect(props: { tenantId: number; tenants: Tenant[]; collectors: Agent[]; value: string; onChange: (v: string) => void; error?: string }) {
  const { t } = useTranslation();
  const slug = props.tenants.find((x) => x.id === props.tenantId)?.slug;
  return (
    <Field label={t("settings.devices.collector")} hint={t("settings.devices.collectorHint")} error={props.error}>
      <select value={props.value} onChange={(e) => props.onChange(e.target.value)}>
        <option value="">{t("settings.devices.central")}</option>
        {props.collectors
          .filter((c) => c.tenant === slug)
          .map((c) => (
            <option key={c.id} value={c.agentId}>
              {c.agentId}
              {c.site ? ` (${c.site})` : ""}
            </option>
          ))}
      </select>
    </Field>
  );
}

function TenantSelect({ tenants, value, onChange }: { tenants: Tenant[]; value: number; onChange: (v: number) => void }) {
  const { t } = useTranslation();
  return (
    <Field label={t("hosts.col.tenant")}>
      <select value={value} onChange={(e) => onChange(Number(e.target.value))}>
        {tenants.map((tn) => (
          <option key={tn.id} value={tn.id}>
            {tn.name}
          </option>
        ))}
      </select>
    </Field>
  );
}

function CheckForm(props: { initial?: Check; draft?: CheckDraft; tenants: Tenant[]; collectors: Agent[]; onDone: () => void }) {
  const { t } = useTranslation();
  const i = props.initial;
  const d = props.draft;
  const draftTenant = d ? props.tenants.find((x) => x.slug === d.tenant)?.id : undefined;
  const [tenantId, setTenantId] = useState(i?.tenantId ?? draftTenant ?? props.tenants[0]?.id ?? 0);
  const [name, setName] = useState(i?.name ?? d?.name ?? "");
  const [type, setType] = useState<Check["type"]>(i?.type ?? d?.type ?? "http");
  const [target, setTarget] = useState(i?.target ?? d?.target ?? "");
  const [collector, setCollector] = useState(i?.collector ?? d?.collector ?? "");
  const [enabled, setEnabled] = useState(i?.enabled ?? true);
  const save = useAction();
  const err = (f: string) => (save.field === f ? save.error : undefined);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (await save.run(() => api.saveCheck(i?.id, { tenantId, name, type, target, collector, enabled }))) props.onDone();
  };
  return (
    <form className="form channel-form" onSubmit={submit}>
      <h3>{i ? t("settings.notifications.editTitle", { name: i.name }) : t("settings.checks.add")}</h3>
      {save.error && !save.field && <ErrorBanner text={save.error} />}
      <div className="form-grid">
        <TenantSelect tenants={props.tenants} value={tenantId} onChange={setTenantId} />
        <Field label={t("settings.notifications.name")} hint={t("settings.devices.nameHint")} error={err("name")}>
          <input required value={name} onChange={(e) => setName(e.target.value)} placeholder="website" />
        </Field>
        <Field label={t("settings.notifications.type")} error={err("type")}>
          <select value={type} onChange={(e) => setType(e.target.value as Check["type"])}>
            {(["http", "tcp", "icmp"] as const).map((ty) => (
              <option key={ty} value={ty}>
                {t(`settings.checks.types.${ty}`)}
              </option>
            ))}
          </select>
        </Field>
        <Field label={t("settings.checks.target")} hint={t(`settings.checks.targetHint.${type}`)} error={err("target")}>
          <input required value={target} onChange={(e) => setTarget(e.target.value)} />
        </Field>
        <CollectorSelect tenantId={tenantId} tenants={props.tenants} collectors={props.collectors} value={collector} onChange={setCollector} error={err("collector")} />
      </div>
      <label className="check">
        <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
        {t("settings.profiles.enabled")}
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

function DeviceForm(props: { initial?: Device; draft?: DeviceDraft; tenants: Tenant[]; collectors: Agent[]; onDone: () => void }) {
  const { t } = useTranslation();
  const i = props.initial;
  const d = props.draft;
  const draftTenant = props.tenants.find((x) => x.slug === d?.tenant)?.id;
  const [tenantId, setTenantId] = useState(i?.tenantId ?? draftTenant ?? props.tenants[0]?.id ?? 0);
  const [name, setName] = useState(i?.name ?? d?.name ?? "");
  const [address, setAddress] = useState(i?.address ?? d?.address ?? "");
  const [collector, setCollector] = useState(i?.collector ?? d?.collector ?? "");
  const [site, setSite] = useState(i?.site ?? "");
  const [modules, setModules] = useState<string[]>((i?.modules ?? "system,if_mib").split(",").filter(Boolean));
  const [version, setVersion] = useState<Device["snmpVersion"]>(i?.snmpVersion ?? "2c");
  const [secret, setSecret] = useState<Record<string, string>>({});
  const [enabled, setEnabled] = useState(i?.enabled ?? true);
  const save = useAction();
  const err = (f: string) => (save.field === f ? save.error : undefined);
  const kept = i?.hasSecret ? t("settings.notifications.secretKept") : undefined;
  const sec = (k: string) => ({ value: secret[k] ?? "", onChange: (e: { target: { value: string } }) => setSecret({ ...secret, [k]: e.target.value }) });

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const ok = await save.run(() =>
      api.saveDevice(i?.id, { tenantId, name, address, collector, site: site.trim(), modules: modules.join(","), snmpVersion: version, enabled, secret }),
    );
    if (ok) props.onDone();
  };

  return (
    <form id="device-form" className="form channel-form" onSubmit={submit}>
      <h3>{i ? t("settings.notifications.editTitle", { name: i.name }) : t("settings.devices.add")}</h3>
      {d && !i && <p className="muted small">{t("unknownSenders.draftHint")}</p>}
      {save.error && !save.field && <ErrorBanner text={save.error} />}
      <div className="form-grid">
        <TenantSelect tenants={props.tenants} value={tenantId} onChange={setTenantId} />
        <Field label={t("settings.notifications.name")} hint={t("settings.devices.nameHint")} error={err("name")}>
          <input required value={name} onChange={(e) => setName(e.target.value)} placeholder="sw-core" />
        </Field>
        <Field label={t("settings.devices.address")} error={err("address")}>
          <input required value={address} onChange={(e) => setAddress(e.target.value)} placeholder="192.168.1.2" />
        </Field>
        <Field label={t("hosts.col.site")} hint={t("settings.profiles.optional")} error={err("site")}>
          <input value={site} onChange={(e) => setSite(e.target.value)} />
        </Field>
        <CollectorSelect tenantId={tenantId} tenants={props.tenants} collectors={props.collectors} value={collector} onChange={setCollector} error={err("collector")} />
        <Field label={t("settings.devices.snmpVersion")}>
          <select value={version} onChange={(e) => setVersion(e.target.value as Device["snmpVersion"])}>
            <option value="2c">SNMP v2c</option>
            <option value="3">SNMP v3</option>
          </select>
        </Field>
        {version === "2c" ? (
          <Field label={t("settings.devices.community")} hint={kept} error={err("secret.community")}>
            <input type="password" autoComplete="new-password" {...sec("community")} />
          </Field>
        ) : (
          <>
            <Field label={t("settings.devices.v3user")} hint={kept} error={err("secret.username")}>
              <input autoComplete="off" {...sec("username")} />
            </Field>
            <Field label={t("settings.devices.authProtocol")} error={err("secret.authProtocol")}>
              <select {...sec("authProtocol")}>
                <option value="">SHA</option>
                {["MD5", "SHA224", "SHA256", "SHA384", "SHA512"].map((p) => (
                  <option key={p}>{p}</option>
                ))}
              </select>
            </Field>
            <Field label={t("settings.devices.authPassword")} error={err("secret.authPassword")}>
              <input type="password" autoComplete="new-password" {...sec("authPassword")} />
            </Field>
            <Field label={t("settings.devices.privProtocol")} error={err("secret.privProtocol")}>
              <select {...sec("privProtocol")}>
                <option value="">AES</option>
                {["DES", "AES192", "AES256"].map((p) => (
                  <option key={p}>{p}</option>
                ))}
              </select>
            </Field>
            <Field label={t("settings.devices.privPassword")} error={err("secret.privPassword")}>
              <input type="password" autoComplete="new-password" {...sec("privPassword")} />
            </Field>
          </>
        )}
      </div>
      <div className="field">
        <span className="field-label">{t("settings.devices.modules")}</span>
        <div className="chips">
          {SNMP_MODULES.map((m) => (
            <label key={m} className="chip">
              <input
                type="checkbox"
                checked={modules.includes(m)}
                onChange={(e) => setModules(e.target.checked ? [...modules, m] : modules.filter((x) => x !== m))}
              />
              {t(`snmpModules.${m}`, { defaultValue: m })}
            </label>
          ))}
        </div>
        {err("modules") && <span className="field-error">{err("modules")}</span>}
      </div>
      <label className="check">
        <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
        {t("settings.profiles.enabled")}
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
