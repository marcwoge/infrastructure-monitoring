// SPDX-License-Identifier: AGPL-3.0-only
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { api, type DiscoveryCollector, type GreenboneConnection, type GreenboneInput, type Tenant } from "../../api";
import { Empty } from "../../components/widgets";
import { ErrorBanner, Field, formatDateTime, useAction } from "../../ui";

type Defaults = { port: number; minQod: number; intervalMinutes: number };
const INTERVALS = [15, 30, 60, 180, 360, 720, 1440];

/** Settings → Greenbone: connections to existing Greenbone / OpenVAS installations whose scan reports are imported. */
export function GreenboneSettings() {
  const { t } = useTranslation();
  const [conns, setConns] = useState<GreenboneConnection[]>([]);
  const [collectors, setCollectors] = useState<DiscoveryCollector[]>([]);
  const [tenants, setTenants] = useState<Tenant[]>([]);
  const [defaults, setDefaults] = useState<Defaults>({ port: 9390, minQod: 70, intervalMinutes: 60 });
  const [edit, setEdit] = useState<{ conn?: GreenboneConnection }>();
  const list = useAction();

  const load = useCallback(() => {
    void list.run(async () => {
      const [r, tn] = await Promise.all([api.greenboneConnections(), api.tenants()]);
      setConns(r.connections);
      setCollectors(r.collectors);
      setDefaults(r.defaults);
      setTenants(tn.tenants);
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  useEffect(load, [load]);

  const act = (fn: () => Promise<unknown>) =>
    void list.run(async () => {
      await fn();
      load();
    });

  return (
    <>
      <section className="card">
        <div className="card-head">
          <h2>{t("settings.greenbone.title")}</h2>
          <button type="button" className="btn btn-small" onClick={() => setEdit({})}>
            {t("settings.greenbone.add")}
          </button>
        </div>
        <p className="muted small">{t("settings.greenbone.intro")}</p>
        <ErrorBanner text={list.error} />
        {conns.length === 0 && !list.busy && <Empty>{t("settings.greenbone.none")}</Empty>}
        {conns.length > 0 && (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t("settings.greenbone.name")}</th>
                  <th>{t("settings.greenbone.reader")}</th>
                  <th>{t("settings.greenbone.address")}</th>
                  <th>{t("settings.greenbone.lastRun")}</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {conns.map((c) => (
                  <ConnectionRow
                    key={c.id}
                    conn={c}
                    busy={list.busy}
                    onEdit={() => setEdit({ conn: c })}
                    onRun={() => act(() => api.runGreenbone(c.id))}
                    onDelete={() => {
                      if (window.confirm(t("settings.greenbone.confirmDelete", { name: c.name }))) act(() => api.deleteGreenbone(c.id));
                    }}
                  />
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
      {edit && (
        <ConnectionForm
          key={edit.conn?.id ?? "new"}
          conn={edit.conn}
          tenants={tenants}
          collectors={collectors}
          defaults={defaults}
          onCancel={() => setEdit(undefined)}
          onDone={() => {
            setEdit(undefined);
            load();
          }}
        />
      )}
    </>
  );
}

function ConnectionRow(props: { conn: GreenboneConnection; busy: boolean; onEdit: () => void; onRun: () => void; onDelete: () => void }) {
  const { t, i18n } = useTranslation();
  const c = props.conn;
  return (
    <tr>
      <td className="strong">
        {c.name}
        {!c.enabled && <span className="muted small"> ({t("settings.greenbone.disabled")})</span>}
        <div className="muted small">{c.tenant || t("settings.greenbone.allTenants")}</div>
      </td>
      <td className="small">{c.collector ? t("settings.greenbone.viaCollector", { collector: c.collector }) : t("settings.greenbone.viaCore")}</td>
      <td className="small">
        {c.address}
        {!c.verifyTls && !c.address.startsWith("/") && <div className="badge badge-warn">{t("settings.greenbone.noVerify")}</div>}
      </td>
      <td className="small">
        {c.running
          ? t("settings.greenbone.running")
          : c.runRequested
            ? t("settings.greenbone.requested")
            : c.lastSuccessAt
              ? t("settings.greenbone.lastRunText", { time: formatDateTime(i18n.language, c.lastSuccessAt), results: c.lastResults, reports: c.lastReports.length })
              : t("settings.greenbone.never")}
        {c.truncated && <div className="badge badge-warn">{t("settings.greenbone.truncated")}</div>}
        {c.lastError && (
          <div className="field-error">
            {c.lastRunAt && formatDateTime(i18n.language, c.lastRunAt) + ": "}
            {c.lastError}
          </div>
        )}
        {c.gmpVersion && <div className="muted">GMP {c.gmpVersion}</div>}
      </td>
      <td className="actions">
        <button type="button" className="btn btn-small" disabled={props.busy || !c.enabled} onClick={props.onRun}>
          {t("settings.greenbone.runNow")}
        </button>
        <button type="button" className="btn btn-small" onClick={props.onEdit}>
          {t("common.edit")}
        </button>
        <button type="button" className="btn btn-small btn-danger" disabled={props.busy} onClick={props.onDelete}>
          {t("common.delete")}
        </button>
      </td>
    </tr>
  );
}

function ConnectionForm(props: {
  conn?: GreenboneConnection;
  tenants: Tenant[];
  collectors: DiscoveryCollector[];
  defaults: Defaults;
  onCancel: () => void;
  onDone: () => void;
}) {
  const { t } = useTranslation();
  const c = props.conn;
  const save = useAction();
  const [name, setName] = useState(c?.name ?? "");
  const [tenant, setTenant] = useState(c?.tenant ?? "");
  const [collector, setCollector] = useState(c?.collector ?? "");
  const [address, setAddress] = useState(c?.address ?? "");
  const [verifyTls, setVerifyTls] = useState(c?.verifyTls ?? true);
  const [ca, setCA] = useState(c?.ca ?? "");
  const [username, setUsername] = useState(c?.username ?? "");
  const [password, setPassword] = useState("");
  const [taskFilter, setTaskFilter] = useState(c?.taskFilter ?? "");
  const [minQod, setMinQod] = useState(c?.minQod ?? props.defaults.minQod);
  const [interval, setIntervalMinutes] = useState(c?.intervalMinutes ?? props.defaults.intervalMinutes);
  const [enabled, setEnabled] = useState(c?.enabled ?? true);
  const fieldErr = (f: string) => (save.field === f ? save.error : undefined);
  // an error of a field without an input of its own is shown above the form
  const shownAtField = ["name", "tenant", "collector", "address", "ca", "username", "password", "taskFilter", "minQod", "intervalMinutes"].some(
    (f) => fieldErr(f) !== undefined,
  );
  const collectors = props.collectors.filter((x) => x.tenant === tenant);
  const socket = address.startsWith("/");

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const input: GreenboneInput = { name, address, verifyTls, ca, username, password, taskFilter, minQod, intervalMinutes: interval, enabled };
    if (!c) {
      input.tenant = tenant;
      input.collector = collector;
    }
    if (await save.run(() => api.saveGreenbone(c?.id, input))) props.onDone();
  };

  return (
    <section className="card">
      <h2>{c ? t("settings.greenbone.editTitle", { name: c.name }) : t("settings.greenbone.add")}</h2>
      <form className="form form-wide" onSubmit={submit}>
        {save.error && !shownAtField && <ErrorBanner text={save.error} />}
        <div className="form-grid">
          <Field label={t("settings.greenbone.name")} error={fieldErr("name")}>
            <input value={name} onChange={(e) => setName(e.target.value)} required maxLength={80} />
          </Field>
          <Field label={t("hosts.col.tenant")} hint={t("settings.greenbone.tenantHint")} error={fieldErr("tenant")}>
            <select
              value={tenant}
              disabled={!!c}
              onChange={(e) => {
                setTenant(e.target.value);
                setCollector("");
              }}
            >
              <option value="">{t("settings.greenbone.allTenants")}</option>
              {props.tenants.map((tn) => (
                <option key={tn.slug} value={tn.slug}>
                  {tn.name}
                </option>
              ))}
            </select>
          </Field>
          <Field label={t("settings.greenbone.reader")} hint={t("settings.greenbone.readerHint")} error={fieldErr("collector")}>
            <select value={collector} disabled={!!c || !tenant} onChange={(e) => setCollector(e.target.value)}>
              <option value="">{t("settings.greenbone.viaCore")}</option>
              {(c?.collector ? [{ tenant: c.tenant, collector: c.collector, site: "", version: "" }] : collectors).map((x) => (
                <option key={x.collector} value={x.collector}>
                  {t("settings.greenbone.viaCollector", { collector: x.collector })}
                </option>
              ))}
            </select>
          </Field>
          <Field label={t("settings.greenbone.address")} hint={t("settings.greenbone.addressHint", { port: props.defaults.port })} error={fieldErr("address")}>
            <input value={address} placeholder={`gvm.example.org:${props.defaults.port}`} onChange={(e) => setAddress(e.target.value)} required />
          </Field>
          <Field label={t("settings.greenbone.username")} hint={t("settings.greenbone.usernameHint")} error={fieldErr("username")}>
            <input value={username} autoComplete="off" onChange={(e) => setUsername(e.target.value)} required />
          </Field>
          <Field
            label={t("settings.greenbone.password")}
            hint={c?.hasCredentials ? t("settings.greenbone.passwordKeep") : undefined}
            error={fieldErr("password")}
          >
            <input type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} required={!c?.hasCredentials} />
          </Field>
          <Field label={t("settings.greenbone.taskFilter")} hint={t("settings.greenbone.taskFilterHint")} error={fieldErr("taskFilter")}>
            <input value={taskFilter} placeholder="tag=ironwatch" maxLength={200} onChange={(e) => setTaskFilter(e.target.value)} />
          </Field>
          <Field label={t("settings.greenbone.minQod")} hint={t("settings.greenbone.minQodHint")} error={fieldErr("minQod")}>
            <input type="number" min={0} max={100} value={minQod} onChange={(e) => setMinQod(Number(e.target.value))} />
          </Field>
          <Field label={t("settings.greenbone.interval")} error={fieldErr("intervalMinutes")}>
            <select value={interval} onChange={(e) => setIntervalMinutes(Number(e.target.value))}>
              {(INTERVALS.includes(interval) ? INTERVALS : [...INTERVALS, interval].sort((a, b) => a - b)).map((m) => (
                <option key={m} value={m}>
                  {m < 60 ? t("settings.greenbone.everyMinutes", { count: m }) : t("settings.greenbone.everyHours", { count: m / 60 })}
                </option>
              ))}
            </select>
          </Field>
        </div>
        {!socket && (
          <>
            <label className="check">
              <input type="checkbox" checked={verifyTls} onChange={(e) => setVerifyTls(e.target.checked)} />
              {t("settings.greenbone.verifyTls")}
            </label>
            {!verifyTls && (
              <div className="banner-warn" role="note">
                {t("settings.greenbone.noVerifyHint")}
              </div>
            )}
            {verifyTls && (
              <Field label={t("settings.greenbone.ca")} hint={t("settings.greenbone.caHint")} error={fieldErr("ca")}>
                <textarea rows={4} value={ca} placeholder="-----BEGIN CERTIFICATE-----" onChange={(e) => setCA(e.target.value)} />
              </Field>
            )}
          </>
        )}
        <label className="check">
          <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
          {t("settings.greenbone.enabled")}
        </label>
        <div className="row">
          <button type="submit" className="btn btn-primary" disabled={save.busy}>
            {t("common.save")}
          </button>
          <button type="button" className="btn" onClick={props.onCancel}>
            {t("common.cancel")}
          </button>
        </div>
      </form>
    </section>
  );
}
