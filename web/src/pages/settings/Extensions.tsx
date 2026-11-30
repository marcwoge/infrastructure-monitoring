// SPDX-License-Identifier: AGPL-3.0-only
import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { url } from "../../base";
import {
  api,
  ApiError,
  settingVisible,
  tr,
  type CatalogEntry,
  type CatalogSignature,
  type ExtInstance,
  type ExtInstanceInput,
  type ExtTestResult,
  type Extension,
  type ExtNetwork,
  type ExtPreview,
  type ExtensionSettings,
  type SignatureStatus,
  type TrustedKey,
  type Agent,
  type Tenant,
} from "../../api";
import { reloadExtensionViews } from "../../extViews";
import { splitRoute } from "../../router";
import { ErrorBanner, Field, formatDateTime, useAction } from "../../ui";

const DOCS_URL = "https://github.com/marcwoge/infrastructure-monitoring/blob/main/docs/";

/** Pre-filled values of a new instance, e.g. from network discovery ("Monitor"). */
export type InstanceDraft = { name: string; tenant: string; collector: string; settings: Record<string, string> };

/**
 * Values for a new instance from the URL (#/settings/extensions?add=<package>&name=…&tenant=…&collector=…&address=…&url=…),
 * as network discovery links them.
 */
function draftFromUrl(): { ext: string; draft: InstanceDraft } | undefined {
  const { params } = splitRoute(window.location.hash.replace(/^#/, ""));
  const ext = params.get("add");
  if (!ext) return undefined;
  const settings: Record<string, string> = {};
  for (const k of ["address", "url"]) {
    const v = params.get(k);
    if (v) settings[k] = v;
  }
  return { ext, draft: { name: params.get("name") ?? "", tenant: params.get("tenant") ?? "", collector: params.get("collector") ?? "", settings } };
}

export function ExtensionIcon({ svg, size = 32 }: { svg?: string; size?: number }) {
  if (!svg) return <span className="ext-icon ext-icon-empty" style={{ width: size, height: size }} aria-hidden="true" />;
  // rendered as image: scripts in uploaded SVGs cannot run
  return <img className="ext-icon" src={`data:image/svg+xml;utf8,${encodeURIComponent(svg)}`} width={size} height={size} alt="" />;
}

export function ExtensionsSettings() {
  const { t, i18n } = useTranslation();
  const lang = i18n.resolvedLanguage;
  const [exts, setExts] = useState<Extension[]>([]);
  const [settings, setSettings] = useState<ExtensionSettings>();
  const [instances, setInstances] = useState<ExtInstance[]>([]);
  const [tenants, setTenants] = useState<Tenant[]>([]);
  const [collectors, setCollectors] = useState<Agent[]>([]);
  const [catalog, setCatalog] = useState<{
    entries: CatalogEntry[];
    error?: string;
    signature?: CatalogSignature;
    updates?: Record<string, string>;
  }>();
  const [problems, setProblems] = useState<string[]>();
  // package shown for review (hosts, TLS) before it is installed
  const [review, setReview] = useState<{ preview: ExtPreview; confirm: () => Promise<unknown> }>();
  const [edit, setEdit] = useState<{ ext: Extension; inst?: ExtInstance; draft?: InstanceDraft }>();
  // package to monitor a discovered device with that is not installed yet
  const [missing, setMissing] = useState<string>();
  const fromUrl = useRef(draftFromUrl());
  const list = useAction();
  const fileRef = useRef<HTMLInputElement>(null);
  // review and errors appear at the top of the page; the catalog button that opened them may be far below
  const noticeRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (review || problems || list.error) noticeRef.current?.scrollIntoView?.({ behavior: "smooth", block: "start" });
  }, [review, problems, list.error]);

  const load = useCallback(() => {
    void list.run(async () => {
      const [e, i, tn, ag] = await Promise.all([api.extensions(), api.extInstances(), api.tenants(), api.agents()]);
      setCollectors(ag.agents.filter((a) => a.kind === "collector" && a.tenant !== "platform"));
      setExts(e.extensions);
      setSettings(e.settings);
      setInstances(i.instances);
      setTenants(tn.tenants);
      const d = fromUrl.current;
      if (d) {
        fromUrl.current = undefined;
        const ext = e.extensions.find((x) => x.id === d.ext);
        if (ext) setEdit({ ext, draft: d.draft });
        else setMissing(d.ext);
      }
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  useEffect(load, [load]);

  const loadCatalog = () => {
    setCatalog(undefined);
    api.extensionCatalog().then(
      (c) => setCatalog({ entries: c.extensions, error: c.error, signature: c.signature, updates: c.updates }),
      (e: Error) => setCatalog({ entries: [], error: e.message }),
    );
  };
  useEffect(loadCatalog, []);

  const changed = () => {
    load();
    void reloadExtensionViews();
  };

  // runs fn and lists the problems of an invalid package
  const withProblems = <T,>(fn: () => Promise<T>) => {
    setProblems(undefined);
    return list.run(async () => {
      try {
        return await fn();
      } catch (e) {
        if (e instanceof ApiError && e.code === "invalid_extension") setProblems(e.message.split("; "));
        throw e;
      }
    });
  };

  const install = async (fn: () => Promise<unknown>) => {
    setReview(undefined);
    try {
      await withProblems(fn);
    } finally {
      changed();
    }
  };

  // packages are checked first; the administrator confirms after seeing which hosts they contact
  const reviewThen = async (preview: () => Promise<ExtPreview>, confirm: (p: ExtPreview) => Promise<unknown>) => {
    setReview(undefined);
    const p = await withProblems(preview);
    if (p) setReview({ preview: p, confirm: () => confirm(p) });
  };

  const upload = (file: File) =>
    void reviewThen(
      () => api.previewExtension(file),
      () => api.installExtension(file),
    );

  const installed = new Map(exts.map((e) => [e.id, e]));

  return (
    <>
      <section className="card">
        <div className="card-head">
          <h2>{t("settings.extensions.title")}</h2>
          <div className="row">
            {settings && (
              <a className="btn" href={settings.browseUrl} target="_blank" rel="noreferrer">
                {t("settings.extensions.browse")}
              </a>
            )}
            <a className="btn" href={DOCS_URL + (lang === "de" ? "de" : "en") + "/extensions.md"} target="_blank" rel="noreferrer">
              {t("settings.extensions.docs")}
            </a>
            <button type="button" className="btn btn-primary" onClick={() => fileRef.current?.click()}>
              {t("settings.extensions.upload")}
            </button>
            <input
              ref={fileRef}
              type="file"
              accept=".yaml,.yml,.json,application/yaml,application/json,text/yaml"
              hidden
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) upload(f);
                e.target.value = "";
              }}
            />
          </div>
        </div>
        <p className="muted small">{t("settings.extensions.intro")}</p>
        <div ref={noticeRef} />
        {missing && (
          <div className="banner-warn" role="status">
            {t("settings.extensions.installFirst", { id: missing })}
          </div>
        )}
        <ErrorBanner text={problems ? undefined : list.error} />
        {problems && (
          <div className="banner-error" role="alert">
            <div className="strong">{t("settings.extensions.invalid")}</div>
            <ul className="problems">
              {problems.map((p) => (
                <li key={p}>
                  <code>{p}</code>
                </li>
              ))}
            </ul>
          </div>
        )}
        {review && (
          <InstallReview
            preview={review.preview}
            busy={list.busy}
            onConfirm={() => void install(review.confirm)}
            onCancel={() => setReview(undefined)}
          />
        )}
        {exts.length === 0 && !list.busy && <p className="muted">{t("settings.extensions.none")}</p>}
        <div className="ext-list">
          {exts.map((x) => (
            <ExtensionCard
              key={x.id}
              ext={x}
              update={catalog?.updates?.[x.id] ?? x.availableVersion}
              instances={instances.filter((i) => i.extensionId === x.id)}
              onChanged={changed}
              onAdd={() => setEdit({ ext: x })}
              onEdit={(inst) => setEdit({ ext: x, inst })}
              run={list.run}
            />
          ))}
        </div>
      </section>

      {edit && (
        <InstanceForm
          key={edit.inst?.id ?? "new-" + edit.ext.id}
          ext={edit.ext}
          inst={edit.inst}
          draft={edit.draft}
          tenants={tenants}
          collectors={collectors}
          onDone={() => {
            setEdit(undefined);
            load();
          }}
        />
      )}

      <section className="card">
        <div className="card-head">
          <h2>{t("settings.extensions.catalog")}</h2>
          <button type="button" className="btn btn-small" onClick={loadCatalog}>
            {t("app.refresh")}
          </button>
        </div>
        <p className="muted small">{t("settings.extensions.catalogIntro")}</p>
        {catalog?.signature && !catalog.error && (
          <div className="row small">
            <SignatureBadge status={catalog.signature.status} publisher={catalog.signature.publisher} />
            {catalog.signature.blocked ? (
              <span className="error">{t("settings.extensions.signature.blockedHint", { error: catalog.signature.error ?? "" })}</span>
            ) : (
              catalog.signature.status === "unsigned" && <span className="muted">{t("settings.extensions.signature.unsignedHint")}</span>
            )}
          </div>
        )}
        {!catalog ? (
          <p className="muted">{t("common.loading")}</p>
        ) : catalog.error ? (
          <p className="error small">{t("settings.extensions.catalogError", { error: catalog.error })}</p>
        ) : catalog.entries.length === 0 ? (
          <p className="muted">{t("settings.extensions.catalogEmpty")}</p>
        ) : (
          <div className="table-wrap">
            <table>
              <tbody>
                {catalog.entries.map((c) => {
                  const have = installed.get(c.id);
                  return (
                    <tr key={c.id}>
                      <td className="wrap">
                        <div className="strong">{tr(c.name, lang)}</div>
                        <div className="muted small">{tr(c.description, lang)}</div>
                      </td>
                      <td className="num">{c.version}</td>
                      <td className="actions">
                        {have && have.version === c.version ? (
                          <span className="badge badge-up">{t("settings.extensions.installed")}</span>
                        ) : have && catalog.signature?.blocked ? (
                          // blocked catalog: no comparison, just what is installed
                          <span className="badge badge-info">{t("settings.extensions.installedVersion", { version: have.version })}</span>
                        ) : have && !catalog.updates?.[c.id] ? (
                          // the installed version is newer: the catalog never downgrades
                          <span className="badge badge-info">{t("settings.extensions.newerInstalled", { version: have.version })}</span>
                        ) : (
                          <button
                            type="button"
                            className="btn btn-small btn-primary"
                            disabled={catalog.signature?.blocked}
                            onClick={() =>
                              void reviewThen(
                                () => api.previewFromCatalog(c.id),
                                (p) => api.installFromCatalog(c.id, p.sha256),
                              )
                            }
                          >
                            {have ? t("settings.extensions.updateTo", { version: c.version }) : t("settings.extensions.install")}
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
        {settings && <CatalogSettings value={settings} onSaved={(s) => (setSettings(s), loadCatalog())} />}
      </section>
    </>
  );
}

/** Package checked but not installed yet: what it contacts and whether it skips TLS checks. */
function InstallReview(props: { preview: ExtPreview; busy: boolean; onConfirm: () => void; onCancel: () => void }) {
  const { t, i18n } = useTranslation();
  const p = props.preview;
  return (
    <div className="ext-review" role="region" aria-label={t("settings.extensions.review.title")}>
      <div className="strong">
        {t("settings.extensions.review.title")}: {tr(p.name, i18n.resolvedLanguage)} <span className="muted small">{p.version}</span>
      </div>
      {p.previousVersion && <p className="small">{t("settings.extensions.review.replaces", { version: p.previousVersion })}</p>}
      {p.author && <p className="muted small">{p.author}</p>}
      <NetworkSummary network={p.network} hasDevice={!!p.class} />
      <div className="row">
        <button type="button" className="btn btn-primary" disabled={props.busy} onClick={props.onConfirm}>
          {t("settings.extensions.install")}
        </button>
        <button type="button" className="btn" onClick={props.onCancel}>
          {t("common.cancel")}
        </button>
      </div>
    </div>
  );
}

function NetworkSummary({ network: n, hasDevice }: { network: ExtNetwork; hasDevice: boolean }) {
  const { t } = useTranslation();
  if (!hasDevice) return <p className="small">{t("settings.extensions.review.noRequests")}</p>;
  return (
    <ul className="small ext-network">
      {n.instanceAddress && <li>{t("settings.extensions.review.instanceAddress")}</li>}
      {n.hosts.length > 0 && (
        <li>
          {t("settings.extensions.review.hosts")}{" "}
          {n.hosts.map((h, i) => (
            <span key={h}>
              {i > 0 && ", "}
              <code>{h}</code>
            </span>
          ))}
        </li>
      )}
      {n.snmp && <li>{t("settings.extensions.review.snmp")}</li>}
      {n.nut && <li>{t("settings.extensions.review.nut")}</li>}
      {n.modbus && <li>{t("settings.extensions.review.modbus")}</li>}
      {n.bacnet && <li>{t("settings.extensions.review.bacnet")}</li>}
      {n.mqtt && <li>{t("settings.extensions.review.mqtt")}</li>}
      <li className={n.insecureTls === "always" ? "warn-text" : undefined}>{t(`settings.extensions.review.tls.${n.insecureTls}`)}</li>
    </ul>
  );
}

/** Label for the publisher signature of a catalog or of a package installed from it. */
function SignatureBadge({ status, publisher }: { status: SignatureStatus; publisher?: string }) {
  const { t } = useTranslation();
  const cls = status === "invalid" ? "badge-down" : status === "unsigned" ? "badge-warn" : status === "verified" ? "badge-up" : "badge-info";
  return <span className={`badge ${cls}`}>{t(`settings.extensions.signature.${status}`, { publisher: publisher ?? "" })}</span>;
}

function ExtensionCard(props: {
  ext: Extension;
  update?: string;
  instances: ExtInstance[];
  onChanged: () => void;
  onAdd: () => void;
  onEdit: (i: ExtInstance) => void;
  run: <T>(fn: () => Promise<T>) => Promise<T | undefined>;
}) {
  const { t, i18n } = useTranslation();
  const lang = i18n.resolvedLanguage;
  const x = props.ext;
  const act = (fn: () => Promise<unknown>) => void props.run(fn).then(props.onChanged);
  return (
    <article className={`ext-card ${x.enabled ? "" : "ext-disabled"}`}>
      <div className="ext-head">
        <ExtensionIcon svg={x.icon} />
        <div className="ext-title">
          <div className="strong">
            {tr(x.name, lang)} <span className="muted small">{x.version}</span>{" "}
            {props.update && <span className="badge badge-warn">{t("settings.extensions.updateAvailable", { version: props.update })}</span>}
          </div>
          <div className="muted small">
            {[x.author, x.license, t(`settings.extensions.class.${x.class ?? "none"}`), x.intervalSeconds && t("settings.extensions.every", { interval: x.intervalSeconds % 60 === 0 ? `${x.intervalSeconds / 60} min` : `${x.intervalSeconds} s` })]
              .filter(Boolean)
              .join(" · ")}
          </div>
        </div>
        <div className="row ext-actions">
          <label className="check small">
            <input type="checkbox" checked={x.enabled} onChange={(e) => act(() => api.setExtensionEnabled(x.id, e.target.checked))} />
            {t("settings.extensions.enabled")}
          </label>
          <a className="btn btn-small" href={url(`/api/v1/extensions/${x.id}/manifest`)}>
            {t("settings.extensions.download")}
          </a>
          {x.homepage && (
            <a className="btn btn-small" href={x.homepage} target="_blank" rel="noreferrer">
              {t("settings.extensions.homepage")}
            </a>
          )}
          <button
            type="button"
            className="btn btn-small btn-danger"
            onClick={() => {
              if (window.confirm(t("settings.extensions.confirmDelete", { name: tr(x.name, lang), count: x.instances }))) act(() => api.deleteExtension(x.id));
            }}
          >
            {t("common.delete")}
          </button>
        </div>
      </div>
      {x.description && <p className="small ext-desc">{tr(x.description, lang)}</p>}
      {x.error && <p className="error small">{x.error}</p>}
      <div className="chips small">
        {x.signature && <SignatureBadge status={x.signature} publisher={x.publisher} />}
        {x.snmp && <span className="chip">SNMP</span>}
        {x.nut && <span className="chip">NUT</span>}
        {x.modbus && <span className="chip">Modbus</span>}
        {x.bacnet && <span className="chip">BACnet</span>}
        {x.mqtt && <span className="chip">MQTT</span>}
        {x.network?.hosts.map((h) => (
          <span key={h} className="chip" title={t("settings.extensions.review.hosts")}>
            {h}
          </span>
        ))}
        {x.network?.insecureTls === "always" && <span className="chip chip-warn">{t("settings.extensions.review.tlsOff")}</span>}
        {x.alerts.length > 0 && <span className="chip">{t("settings.extensions.alertCount", { count: x.alerts.length })}</span>}
        {!!x.syslogRules && (
          <span className="chip" title={t("settings.extensions.syslogHint")}>
            {t("settings.extensions.syslogCount", { count: x.syslogRules })}
          </span>
        )}
        {x.dashboards.map((d) => (
          <a key={d.id} className="chip" href={`#/dashboards/${x.id}/${d.id}`}>
            {t("settings.extensions.dashboard")}: {tr(d.title, lang)}
          </a>
        ))}
      </div>
      {x.class && (
        <div className="ext-instances">
          {props.instances.length > 0 && (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>{t("hosts.col.status")}</th>
                    <th>{t("settings.notifications.name")}</th>
                    <th>{t("hosts.col.tenant")}</th>
                    <th>{t("hosts.col.site")}</th>
                    <th>{t("settings.devices.collector")}</th>
                    <th>{t("settings.extensions.lastRun")}</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {props.instances.map((i) => (
                    <tr key={i.id} className={i.enabled ? "" : "row-muted"}>
                      <td>
                        {i.lastUp === null ? (
                          <span className="badge badge-info">{t("checks.noData")}</span>
                        ) : (
                          <span className={`badge ${i.lastUp ? "badge-up" : "badge-down"}`} title={i.lastError ?? ""}>
                            {i.lastUp ? t("checks.ok") : t("checks.failed")}
                          </span>
                        )}
                      </td>
                      <td className="strong">{i.name}</td>
                      <td>{i.tenantSlug}</td>
                      <td>{i.site || "–"}</td>
                      <td>{i.collector || t("settings.devices.central")}</td>
                      <td className="wrap small">
                        {formatDateTime(lang, i.lastRunAt)}
                        {i.lastError && <div className="error">{i.lastError}</div>}
                      </td>
                      <td className="actions">
                        <button type="button" className="btn btn-small" onClick={() => props.onEdit(i)}>
                          {t("common.edit")}
                        </button>
                        <button
                          type="button"
                          className="btn btn-small btn-danger"
                          onClick={() => {
                            if (window.confirm(t("settings.extensions.confirmDeleteInstance", { name: i.name }))) act(() => api.deleteExtInstance(i.id));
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
          <button type="button" className="btn btn-small" disabled={!x.enabled} onClick={props.onAdd}>
            {x.class === "network" ? t("settings.extensions.addDevice") : t("settings.extensions.addService")}
          </button>
        </div>
      )}
    </article>
  );
}

function InstanceForm({
  ext,
  inst,
  draft,
  tenants,
  collectors,
  onDone,
}: {
  ext: Extension;
  inst?: ExtInstance;
  draft?: InstanceDraft;
  tenants: Tenant[];
  collectors: Agent[];
  onDone: () => void;
}) {
  const { t, i18n } = useTranslation();
  const lang = i18n.resolvedLanguage;
  const save = useAction();
  const test = useAction();
  const [result, setResult] = useState<ExtTestResult>();
  const [form, setForm] = useState<ExtInstanceInput>(() => ({
    extensionId: ext.id,
    tenantId: inst?.tenantId ?? tenants.find((tn) => tn.slug === draft?.tenant)?.id ?? tenants[0]?.id ?? 0,
    name: inst?.name ?? draft?.name ?? "",
    site: inst?.site ?? "",
    collector: inst?.collector ?? draft?.collector ?? "",
    enabled: inst?.enabled ?? true,
    settings: Object.fromEntries(
      ext.settings.map((s) => [s.key, inst?.settings[s.key] ?? draft?.settings[s.key] ?? (s.type === "password" ? "" : (s.default ?? ""))]),
    ),
  }));
  const tenantSlug = tenants.find((tn) => tn.id === form.tenantId)?.slug;
  const siteCollectors = collectors.filter((c) => c.tenant === tenantSlug);
  const setSetting = (k: string, v: string) => setForm((f) => ({ ...f, settings: { ...f.settings, [k]: v } }));
  const fieldErr = (f: string) => (save.field === f ? save.error : test.field === f ? test.error : undefined);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (await save.run(() => api.saveExtInstance(inst?.id, form))) onDone();
  };

  return (
    <section className="card">
      <h2>
        {inst ? t("settings.extensions.editInstance", { name: inst.name }) : t("settings.extensions.newInstance", { ext: tr(ext.name, lang) })}
      </h2>
      <form className="form form-wide" onSubmit={submit}>
        {(save.error && !save.field) || (test.error && !test.field) ? <ErrorBanner text={save.error ?? test.error} /> : null}
        <div className="form-grid">
          <Field label={t("settings.notifications.name")} hint={t("settings.extensions.nameHint")} error={fieldErr("name")}>
            <input required value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
          </Field>
          <Field label={t("hosts.col.tenant")} error={fieldErr("tenantId")}>
            <select value={form.tenantId} onChange={(e) => setForm({ ...form, tenantId: Number(e.target.value) })}>
              {tenants.map((tn) => (
                <option key={tn.id} value={tn.id}>
                  {tn.name}
                </option>
              ))}
            </select>
          </Field>
          <Field label={t("settings.devices.collector")} hint={t("settings.extensions.collectorHint")} error={fieldErr("collector")}>
            <select value={form.collector} onChange={(e) => setForm({ ...form, collector: e.target.value })}>
              <option value="">{t("settings.devices.central")}</option>
              {siteCollectors.map((c) => (
                <option key={c.id} value={c.agentId}>
                  {c.agentId}
                  {c.site ? ` (${c.site})` : ""}
                </option>
              ))}
            </select>
          </Field>
          <Field label={t("hosts.col.site")} hint={t("settings.profiles.optional")} error={fieldErr("site")}>
            <input value={form.site} onChange={(e) => setForm({ ...form, site: e.target.value })} />
          </Field>
          {ext.settings.map((s) => {
            if (!settingVisible(s, form.settings, ext.settings)) return null;
            const label = tr(s.label, lang) + (s.required ? " *" : "");
            const hint =
              s.type === "password" && inst?.hasSecret ? t("settings.notifications.secretKept") : tr(s.help, lang) || undefined;
            const v = form.settings[s.key] ?? "";
            return (
              <Field key={s.key} label={label} hint={hint} error={fieldErr("settings." + s.key)}>
                {s.type === "select" ? (
                  <select value={v} onChange={(e) => setSetting(s.key, e.target.value)}>
                    {!s.required && <option value="" />}
                    {s.options?.map((o) => (
                      <option key={o} value={o}>
                        {o}
                      </option>
                    ))}
                  </select>
                ) : s.type === "bool" ? (
                  <label className="check">
                    <input type="checkbox" checked={v === "true"} onChange={(e) => setSetting(s.key, String(e.target.checked))} />
                    {label}
                  </label>
                ) : (
                  <input
                    type={s.type === "password" ? "password" : s.type === "number" ? "number" : "text"}
                    autoComplete={s.type === "password" ? "new-password" : "off"}
                    value={v}
                    placeholder={s.type === "password" && inst?.hasSecret ? "••••••••" : s.default}
                    onChange={(e) => setSetting(s.key, e.target.value)}
                  />
                )}
              </Field>
            );
          })}
        </div>
        <label className="check">
          <input type="checkbox" checked={form.enabled} onChange={(e) => setForm({ ...form, enabled: e.target.checked })} />
          {t("settings.profiles.enabled")}
        </label>
        <div className="row">
          <button className="btn btn-primary" disabled={save.busy}>
            {t("common.save")}
          </button>
          <button
            type="button"
            className="btn"
            disabled={test.busy}
            onClick={() => {
              setResult(undefined);
              void test.run(() => api.testExtInstance({ ...form, id: inst?.id })).then((r) => r && setResult(r));
            }}
          >
            {test.busy
              ? form.collector
                ? t("settings.extensions.testingVia", { collector: form.collector })
                : t("settings.extensions.testing")
              : t("settings.extensions.test")}
          </button>
          <button type="button" className="btn" onClick={onDone}>
            {t("common.cancel")}
          </button>
        </div>
      </form>
      {result && <TestResult r={result} />}
    </section>
  );
}

function TestResult({ r }: { r: ExtTestResult }) {
  const { t } = useTranslation();
  return (
    <div className="subsection">
      <h3>
        <span className={`badge ${r.up ? "badge-up" : "badge-down"}`}>{r.up ? t("settings.extensions.testOk") : t("settings.extensions.testFailed")}</span>{" "}
        <span className="muted small">{r.durationMs} ms</span>
      </h3>
      <ul className="plain-list small">
        {r.requests.map((q) => (
          <li key={q.id}>
            <code>{q.id}</code> {q.status ? `HTTP ${q.status}` : ""} · {t("settings.extensions.values", { count: q.samples })}
            {q.error && (
              <span className={q.optional ? "muted" : "error"}>
                {" "}
                · {q.error}
                {q.optional ? ` (${t("settings.extensions.optional")})` : ""}
              </span>
            )}
            {q.warning && <span className="warn-text"> · {q.warning}</span>}
            {q.details && q.details.length > 0 && (
              <ul className="plain-list muted">
                {q.details.map((d, i) => (
                  <li key={i}>
                    <code>{d}</code>
                  </li>
                ))}
              </ul>
            )}
          </li>
        ))}
      </ul>
      {r.samples.length > 0 && (
        <details className="advanced">
          <summary>{t("settings.extensions.showValues", { count: r.samples.length })}</summary>
          <div className="table-wrap">
            <table>
              <tbody>
                {r.samples.slice(0, 200).map((s, i) => (
                  <tr key={i}>
                    <td>
                      <code>{s.name}</code>
                    </td>
                    <td className="small wrap">
                      {Object.entries(s.labels ?? {})
                        .map(([k, v]) => `${k}="${v}"`)
                        .join(", ")}
                    </td>
                    <td className="num">{s.value}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </details>
      )}
    </div>
  );
}

function CatalogSettings({ value, onSaved }: { value: ExtensionSettings; onSaved: (s: ExtensionSettings) => void }) {
  const { t } = useTranslation();
  const [v, setV] = useState(value);
  const [targets, setTargets] = useState((value.allowedTargets ?? []).join("\n"));
  const [keys, setKeys] = useState(formatKeys(value.trustedKeys));
  const save = useAction();
  return (
    <details className="advanced subsection">
      <summary>{t("settings.extensions.catalogSource")}</summary>
      <form
        className="form"
        onSubmit={(e) => {
          e.preventDefault();
          const allowedTargets = targets
            .split(/[\s,]+/)
            .map((x) => x.trim())
            .filter(Boolean);
          void save
            .run(() => api.saveExtensionSettings({ ...v, allowedTargets, trustedKeys: parseKeys(keys) }))
            .then((s) => {
              if (!s) return;
              setTargets(s.allowedTargets.join("\n"));
              setKeys(formatKeys(s.trustedKeys));
              setV(s);
              onSaved(s);
            });
        }}
      >
        <ErrorBanner text={save.field ? undefined : save.error} />
        <Field label={t("settings.extensions.catalogUrl")} hint={t("settings.extensions.catalogUrlHint")} error={save.field === "catalogUrl" ? save.error : undefined}>
          <input value={v.catalogUrl} onChange={(e) => setV({ ...v, catalogUrl: e.target.value })} />
        </Field>
        <Field label={t("settings.extensions.browseUrl")} error={save.field === "browseUrl" ? save.error : undefined}>
          <input value={v.browseUrl} onChange={(e) => setV({ ...v, browseUrl: e.target.value })} />
        </Field>
        <Field label={t("settings.extensions.allowedTargets")} hint={t("settings.extensions.allowedTargetsHint")} error={save.field === "allowedTargets" ? save.error : undefined}>
          <textarea rows={3} value={targets} onChange={(e) => setTargets(e.target.value)} placeholder={"vsphere-exporter:9752\n10.182.0.50/32"} spellCheck={false} />
        </Field>
        <Field label={t("settings.extensions.trustedKeys")} hint={t("settings.extensions.trustedKeysHint")} error={save.field === "trustedKeys" ? save.error : undefined}>
          <textarea rows={3} value={keys} onChange={(e) => setKeys(e.target.value)} placeholder="ed25519:… Example Publisher" spellCheck={false} />
        </Field>
        <Field label="" error={save.field === "requireSignature" ? save.error : undefined}>
          <label className="check">
            <input type="checkbox" checked={!!v.requireSignature} onChange={(e) => setV({ ...v, requireSignature: e.target.checked })} />
            {t("settings.extensions.requireSignature")}
          </label>
          {!v.requireSignature && parseKeys(keys).length > 0 && <p className="warn-text small">{t("settings.extensions.labelOnlyHint")}</p>}
        </Field>
        <button className="btn" disabled={save.busy}>
          {t("common.save")}
        </button>
      </form>
    </details>
  );
}

/** Trusted keys as text: one per line, "ed25519:<key> Name". */
function formatKeys(keys: TrustedKey[] | undefined): string {
  return (keys ?? []).map((k) => (k.name ? `${k.publicKey} ${k.name}` : k.publicKey)).join("\n");
}

function parseKeys(text: string): TrustedKey[] {
  return text
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean)
    .map((l) => {
      const [publicKey, ...name] = l.split(/\s+/);
      return { publicKey, name: name.join(" ") };
    });
}
