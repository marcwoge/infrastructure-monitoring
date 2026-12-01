// SPDX-License-Identifier: AGPL-3.0-only
import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import {
  api,
  type DiscoveredDevice,
  type DiscoveryCollector,
  type DiscoverySNMP,
  type DiscoverySite,
  type DiscoverySiteInput,
  type Extension,
} from "../../api";
import { Empty } from "../../components/widgets";
import { ErrorBanner, Field, formatDateTime, useAction } from "../../ui";

type Defaults = { ports: number[]; rate: number; intervalHours: number };
const INTERVALS = [1, 6, 12, 24, 48, 168];
const STATUS_FILTERS = ["open", "all", "new", "known", "ignored", "monitored"] as const;
type StatusFilter = (typeof STATUS_FILTERS)[number];

/** A valid object name (A-Z a-z 0-9 . _ -, at most 63 characters) from a discovered device. */
export function discoveredName(d: Pick<DiscoveredDevice, "hostname" | "snmpName" | "ip">): string {
  const base = (d.hostname || d.snmpName || "").split(".")[0];
  const clean = base
    .replace(/[^A-Za-z0-9._-]+/g, "-")
    .replace(/^[^A-Za-z0-9]+/, "")
    .slice(0, 63);
  return clean || "dev-" + d.ip.replace(/[^A-Za-z0-9]+/g, "-").slice(0, 59);
}

/**
 * Where "Monitor" leads: the form of the best matching package (address and URL pre-filled), else the SNMP device
 * form.
 */
export function monitorHref(d: DiscoveredDevice): string {
  const name = discoveredName(d);
  const pkg = d.packages[0];
  if (pkg) {
    const host = d.hostname || d.ip;
    const p = new URLSearchParams({
      add: pkg.id,
      name,
      tenant: d.tenant,
      collector: d.collector,
      address: d.ip,
      url: "https://" + host + (pkg.port ? ":" + pkg.port : ""),
    });
    return "#/settings/extensions?" + p.toString();
  }
  return "#/settings/devices?" + new URLSearchParams({ add: "1", name, address: d.ip, collector: d.collector, tenant: d.tenant }).toString();
}

const lines = (s: string) =>
  s
    .split(/[\s,;]+/)
    .map((x) => x.trim())
    .filter(Boolean);

export function NetworkDiscoverySettings() {
  const { t } = useTranslation();
  const [sites, setSites] = useState<DiscoverySite[]>([]);
  const [collectors, setCollectors] = useState<DiscoveryCollector[]>([]);
  const [defaults, setDefaults] = useState<Defaults>({ ports: [], rate: 100, intervalHours: 24 });
  const [edit, setEdit] = useState<{ site?: DiscoverySite; collector?: DiscoveryCollector }>();
  const [reload, setReload] = useState(0);
  const list = useAction();

  const load = useCallback(() => {
    void list.run(async () => {
      const r = await api.discoverySites();
      setSites(r.sites);
      setCollectors(r.collectors);
      setDefaults(r.defaults);
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  useEffect(load, [load]);

  const unconfigured = collectors.filter((c) => !sites.some((s) => s.tenant === c.tenant && s.collector === c.collector));
  const act = (fn: () => Promise<unknown>) =>
    void list.run(async () => {
      await fn();
      load();
      setReload((n) => n + 1);
    });

  return (
    <>
      <section className="card">
        <h2>{t("settings.netDiscovery.title")}</h2>
        <p className="muted small">{t("settings.netDiscovery.intro")}</p>
        <div className="banner-warn" role="note">
          {t("settings.netDiscovery.legal")}
        </div>
        <ErrorBanner text={list.error} />
        {sites.length === 0 && !list.busy && <Empty>{t("settings.netDiscovery.noSites")}</Empty>}
        {sites.length > 0 && (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t("settings.devices.collector")}</th>
                  <th>{t("hosts.col.tenant")}</th>
                  <th>{t("settings.netDiscovery.subnets")}</th>
                  <th>{t("settings.netDiscovery.interval")}</th>
                  <th>{t("settings.netDiscovery.lastRun")}</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {sites.map((s) => (
                  <SiteRow
                    key={s.id}
                    site={s}
                    busy={list.busy}
                    onEdit={() => setEdit({ site: s })}
                    onRun={() => act(() => api.runDiscoverySite(s.id))}
                    onDelete={() => {
                      if (window.confirm(t("settings.netDiscovery.confirmDelete", { collector: s.collector }))) act(() => api.deleteDiscoverySite(s.id));
                    }}
                  />
                ))}
              </tbody>
            </table>
          </div>
        )}
        {unconfigured.length > 0 && (
          <div className="row">
            <select
              aria-label={t("settings.netDiscovery.add")}
              value=""
              onChange={(e) => {
                const c = unconfigured[Number(e.target.value)];
                if (c) setEdit({ collector: c });
              }}
            >
              <option value="">{t("settings.netDiscovery.add")}</option>
              {unconfigured.map((c, i) => (
                <option key={c.tenant + "/" + c.collector} value={i}>
                  {c.collector} ({c.tenant}
                  {c.site ? ", " + c.site : ""})
                </option>
              ))}
            </select>
          </div>
        )}
        {collectors.length === 0 && !list.busy && <p className="muted small">{t("settings.netDiscovery.noCollectors")}</p>}
      </section>

      {edit && (
        <SiteForm
          key={edit.site?.id ?? edit.collector?.tenant + "/" + edit.collector?.collector}
          site={edit.site}
          collector={edit.collector}
          defaults={defaults}
          onDone={() => {
            setEdit(undefined);
            load();
          }}
        />
      )}

      <DeviceList sites={sites} reload={reload} onAcknowledge={(id) => act(() => api.acknowledgeDiscoverySite(id))} />
    </>
  );
}

function SiteRow(props: { site: DiscoverySite; busy: boolean; onEdit: () => void; onRun: () => void; onDelete: () => void }) {
  const { t, i18n } = useTranslation();
  const s = props.site;
  return (
    <tr>
      <td className="strong">
        {s.collector}
        {!s.enabled && <span className="muted small"> ({t("settings.netDiscovery.disabled")})</span>}
      </td>
      <td>{s.tenant}</td>
      <td className="small">{s.subnets.join(", ") || "–"}</td>
      <td className="small">{t("settings.netDiscovery.everyHours", { count: s.intervalHours })}</td>
      <td className="small">
        {s.running
          ? t("settings.netDiscovery.running")
          : s.runLost
            ? t("settings.netDiscovery.lost")
          : s.runRequested
            ? t("settings.netDiscovery.requested")
            : s.lastRunAt
              ? t("settings.netDiscovery.lastRunText", { time: formatDateTime(i18n.language, s.lastRunAt), found: s.lastFound, scanned: s.lastScanned })
              : t("settings.netDiscovery.never")}
        {s.lastError && <div className="muted">{s.lastError}</div>}
      </td>
      <td className="actions">
        <button type="button" className="btn btn-small" disabled={props.busy || !s.enabled} onClick={props.onRun}>
          {t("settings.netDiscovery.runNow")}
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

const emptyCredential = (): DiscoverySNMP => ({ version: "2c", community: "" });

function SiteForm(props: { site?: DiscoverySite; collector?: DiscoveryCollector; defaults: Defaults; onDone: () => void }) {
  const { t } = useTranslation();
  const s = props.site;
  const save = useAction();
  const [enabled, setEnabled] = useState(s?.enabled ?? true);
  const [subnets, setSubnets] = useState((s?.subnets ?? []).join("\n"));
  const [exclude, setExclude] = useState((s?.exclude ?? []).join("\n"));
  const [ports, setPorts] = useState((s?.ports.length ? s.ports : props.defaults.ports).join(", "));
  const [rate, setRate] = useState(s?.rate ?? props.defaults.rate);
  const [interval, setIntervalHours] = useState(s?.intervalHours ?? props.defaults.intervalHours);
  const [alertUnknown, setAlertUnknown] = useState(s?.alertUnknown ?? false);
  // credentials are only sent when they are (re)entered
  const [replaceSnmp, setReplaceSnmp] = useState(!s?.hasSnmp);
  const [creds, setCreds] = useState<DiscoverySNMP[]>([]);
  const fieldErr = (f: string) => (save.field === f || save.field?.startsWith(f + ".") ? save.error : undefined);
  // an error of a field without an input of its own (e.g. collector or tenant) is shown above the form
  const shownAtField = ["subnets", "exclude", "ports", "rate", "intervalHours", "snmp"].some((f) => fieldErr(f) !== undefined);
  const setCred = (i: number, c: Partial<DiscoverySNMP>) => setCreds((cs) => cs.map((x, j) => (j === i ? { ...x, ...c } : x)));

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const input: DiscoverySiteInput = {
      enabled,
      subnets: lines(subnets),
      exclude: lines(exclude),
      ports: lines(ports).map(Number),
      rate,
      intervalHours: interval,
      alertUnknown,
    };
    if (!s) {
      input.tenant = props.collector?.tenant;
      input.collector = props.collector?.collector;
    }
    if (replaceSnmp) input.snmp = creds;
    if (await save.run(() => api.saveDiscoverySite(s?.id, input))) props.onDone();
  };

  const collector = s?.collector ?? props.collector?.collector;
  return (
    <section className="card">
      <h2>{t("settings.netDiscovery.formTitle", { collector })}</h2>
      <form className="form form-wide" onSubmit={submit}>
        {save.error && !shownAtField && <ErrorBanner text={save.error} />}
        <div className="form-grid">
          <Field label={t("settings.netDiscovery.subnets")} hint={t("settings.netDiscovery.subnetsHint")} error={fieldErr("subnets")}>
            <textarea rows={4} value={subnets} placeholder="192.168.10.0/24" onChange={(e) => setSubnets(e.target.value)} />
          </Field>
          <Field label={t("settings.netDiscovery.exclude")} hint={t("settings.netDiscovery.excludeHint")} error={fieldErr("exclude")}>
            <textarea rows={4} value={exclude} placeholder="192.168.10.1" onChange={(e) => setExclude(e.target.value)} />
          </Field>
          <Field label={t("settings.netDiscovery.ports")} hint={t("settings.netDiscovery.portsHint")} error={fieldErr("ports")}>
            <input value={ports} onChange={(e) => setPorts(e.target.value)} />
          </Field>
          <Field label={t("settings.netDiscovery.rate")} hint={t("settings.netDiscovery.rateHint")} error={fieldErr("rate")}>
            <input type="number" min={1} max={2000} value={rate} onChange={(e) => setRate(Number(e.target.value))} />
          </Field>
          <Field label={t("settings.netDiscovery.interval")} error={fieldErr("intervalHours")}>
            <select value={interval} onChange={(e) => setIntervalHours(Number(e.target.value))}>
              {(INTERVALS.includes(interval) ? INTERVALS : [...INTERVALS, interval].sort((a, b) => a - b)).map((h) => (
                <option key={h} value={h}>
                  {t("settings.netDiscovery.everyHours", { count: h })}
                </option>
              ))}
            </select>
          </Field>
        </div>
        <label className="check">
          <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
          {t("settings.netDiscovery.enabled")}
        </label>
        <label className="check">
          <input type="checkbox" checked={alertUnknown} onChange={(e) => setAlertUnknown(e.target.checked)} />
          {t("settings.netDiscovery.alertUnknown")}
        </label>
        <p className="muted small">{t("settings.netDiscovery.alertHint")}</p>

        <h3>{t("settings.netDiscovery.snmpTitle")}</h3>
        <p className="muted small">{t("settings.netDiscovery.snmpHint")}</p>
        {s?.hasSnmp && (
          <label className="check">
            <input
              type="checkbox"
              checked={replaceSnmp}
              onChange={(e) => {
                setReplaceSnmp(e.target.checked);
                setCreds([]);
              }}
            />
            {t("settings.netDiscovery.replaceSnmp", { count: s.snmpCount })}
          </label>
        )}
        {save.error && save.field === "snmp" && <ErrorBanner text={save.error} />}
        {replaceSnmp && (
          <>
            {creds.map((c, i) => (
              <div key={i} className="form-grid">
                <Field label={t("settings.netDiscovery.snmpVersion")} error={save.field === "snmp." + i ? save.error : undefined}>
                  <select value={c.version} onChange={(e) => setCred(i, { version: e.target.value })}>
                    <option value="2c">2c</option>
                    <option value="3">3</option>
                    <option value="1">1</option>
                  </select>
                </Field>
                {c.version !== "3" ? (
                  <Field label={t("settings.netDiscovery.community")}>
                    <input type="password" autoComplete="off" value={c.community ?? ""} onChange={(e) => setCred(i, { community: e.target.value })} />
                  </Field>
                ) : (
                  <>
                    <Field label={t("settings.netDiscovery.user")}>
                      <input value={c.user ?? ""} onChange={(e) => setCred(i, { user: e.target.value })} />
                    </Field>
                    <Field label={t("settings.netDiscovery.authProtocol")}>
                      <select value={c.authProtocol ?? "SHA"} onChange={(e) => setCred(i, { authProtocol: e.target.value })}>
                        {["SHA", "SHA256", "SHA512", "SHA224", "SHA384", "MD5"].map((p) => (
                          <option key={p}>{p}</option>
                        ))}
                      </select>
                    </Field>
                    <Field label={t("settings.netDiscovery.authPassword")}>
                      <input type="password" autoComplete="off" value={c.authPassword ?? ""} onChange={(e) => setCred(i, { authPassword: e.target.value })} />
                    </Field>
                    <Field label={t("settings.netDiscovery.privProtocol")}>
                      <select value={c.privProtocol ?? "AES"} onChange={(e) => setCred(i, { privProtocol: e.target.value })}>
                        {["AES", "AES256", "AES192", "AES256C", "AES192C", "DES"].map((p) => (
                          <option key={p}>{p}</option>
                        ))}
                      </select>
                    </Field>
                    <Field label={t("settings.netDiscovery.privPassword")}>
                      <input type="password" autoComplete="off" value={c.privPassword ?? ""} onChange={(e) => setCred(i, { privPassword: e.target.value })} />
                    </Field>
                  </>
                )}
                <div className="row">
                  <button type="button" className="btn btn-small" onClick={() => setCreds((cs) => cs.filter((_, j) => j !== i))}>
                    {t("settings.netDiscovery.removeCredential")}
                  </button>
                </div>
              </div>
            ))}
            <div className="row">
              <button type="button" className="btn btn-small" onClick={() => setCreds((cs) => [...cs, emptyCredential()])}>
                {t("settings.netDiscovery.addCredential")}
              </button>
            </div>
          </>
        )}
        <div className="row">
          <button className="btn btn-primary" disabled={save.busy}>
            {t("common.save")}
          </button>
          <button type="button" className="btn" onClick={props.onDone}>
            {t("common.cancel")}
          </button>
        </div>
      </form>
    </section>
  );
}

function DeviceList({ sites, reload, onAcknowledge }: { sites: DiscoverySite[]; reload: number; onAcknowledge: (site: number) => void }) {
  const { t, i18n } = useTranslation();
  const [site, setSite] = useState(0);
  const [filter, setFilter] = useState<StatusFilter>("open");
  const [devices, setDevices] = useState<DiscoveredDevice[]>();
  const [installed, setInstalled] = useState<Map<string, Extension>>(new Map());
  const load = useAction();
  const act = useAction();

  const fetchDevices = useCallback(() => {
    void load.run(async () => setDevices((await api.discoveredDevices(site || undefined)).devices));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [site]);
  useEffect(fetchDevices, [fetchDevices, reload]);
  useEffect(() => {
    api.extensions().then(
      (r) => setInstalled(new Map(r.extensions.map((e) => [e.id, e]))),
      () => undefined,
    );
  }, []);

  const shown = useMemo(
    () =>
      (devices ?? []).filter((d) => {
        switch (filter) {
          case "open":
            return d.status === "new" && !d.monitored;
          case "monitored":
            return d.monitored;
          case "all":
            return true;
          default:
            return d.status === filter;
        }
      }),
    [devices, filter],
  );
  const setStatus = (d: DiscoveredDevice, status: DiscoveredDevice["status"]) =>
    void act.run(async () => {
      await api.setDiscoveredStatus(d.id, status);
      setDevices((ds) => ds?.map((x) => (x.id === d.id ? { ...x, status } : x)));
    });
  const fmt = (iso: string) => formatDateTime(i18n.language, iso);
  const pkgName = (id: string) => {
    const e = installed.get(id);
    return e ? (e.name[i18n.resolvedLanguage ?? "en"] ?? e.name.en ?? id) : id;
  };

  return (
    <section className="card">
      <div className="card-head">
        <h2>{t("settings.netDiscovery.devicesTitle")}</h2>
        <div className="row">
          <select aria-label={t("settings.devices.collector")} value={site} onChange={(e) => setSite(Number(e.target.value))}>
            <option value={0}>{t("settings.netDiscovery.allSites")}</option>
            {sites.map((s) => (
              <option key={s.id} value={s.id}>
                {s.collector} ({s.tenant})
              </option>
            ))}
          </select>
          <div className="segmented" role="group" aria-label={t("settings.netDiscovery.filter")}>
            {STATUS_FILTERS.map((f) => (
              <button key={f} type="button" className={f === filter ? "active" : ""} aria-pressed={f === filter} onClick={() => setFilter(f)}>
                {t(`settings.netDiscovery.filters.${f}`)}
              </button>
            ))}
          </div>
          {site > 0 && (
            <button type="button" className="btn btn-small" onClick={() => onAcknowledge(site)}>
              {t("settings.netDiscovery.acknowledgeAll")}
            </button>
          )}
        </div>
      </div>
      <p className="muted small">{t("settings.netDiscovery.devicesIntro")}</p>
      <ErrorBanner text={load.error ?? act.error} />
      {devices && shown.length === 0 && <Empty>{t("settings.netDiscovery.noDevices")}</Empty>}
      {shown.length > 0 && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{t("settings.netDiscovery.col.address")}</th>
                <th>{t("settings.netDiscovery.col.mac")}</th>
                <th>{t("settings.netDiscovery.col.name")}</th>
                <th>{t("settings.netDiscovery.col.ports")}</th>
                <th>{t("settings.netDiscovery.col.snmp")}</th>
                <th>{t("settings.netDiscovery.col.type")}</th>
                <th>{t("settings.netDiscovery.col.seen")}</th>
                <th>{t("settings.netDiscovery.col.status")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {shown.map((d) => (
                <tr key={d.id} className={d.inLastRun ? undefined : "muted"}>
                  <td className="num strong">
                    {d.ip}
                    <div className="muted small">
                      {d.collector} ({d.tenant})
                    </div>
                  </td>
                  <td className="small">
                    {d.mac || "–"}
                    {d.randomMac && <div className="muted">{t("settings.netDiscovery.randomMac")}</div>}
                    {d.vendor && <div className="muted">{d.vendor}</div>}
                  </td>
                  <td className="small">{d.hostname || "–"}</td>
                  <td className="small">{d.ports.join(", ") || "–"}</td>
                  <td className="small wrap">
                    {d.snmpName && <div className="strong">{d.snmpName}</div>}
                    {d.snmpDescr && <div>{d.snmpDescr}</div>}
                    {d.snmpObjectId && <div className="muted">{d.snmpObjectId}</div>}
                    {!d.snmpName && !d.snmpDescr && !d.snmpObjectId && "–"}
                  </td>
                  <td className="small">
                    {d.type ? t(`settings.netDiscovery.types.${d.type}`, { defaultValue: d.type }) : t("settings.netDiscovery.types.unknown")}
                    {d.packages.map((p) => (
                      <div key={p.id} className="muted">
                        {pkgName(p.id)}
                        {!installed.has(p.id) && " – " + t("settings.netDiscovery.notInstalled")}
                      </div>
                    ))}
                  </td>
                  <td className="small">
                    {t("settings.netDiscovery.firstSeen", { time: fmt(d.firstSeen) })}
                    <div>{t("settings.netDiscovery.lastSeen", { time: fmt(d.lastSeen) })}</div>
                  </td>
                  <td className="small">
                    {d.monitored ? t("settings.netDiscovery.monitored") : t(`settings.netDiscovery.status.${d.status}`)}
                    {d.statusBy && d.status !== "new" && <div className="muted">{d.statusBy}</div>}
                  </td>
                  <td className="actions">
                    {!d.monitored && (
                      <a className="btn btn-small btn-primary" href={monitorHref(d)}>
                        {t("settings.netDiscovery.monitor")}
                      </a>
                    )}
                    {d.status !== "known" && (
                      <button type="button" className="btn btn-small" disabled={act.busy} onClick={() => setStatus(d, "known")}>
                        {t("settings.netDiscovery.markKnown")}
                      </button>
                    )}
                    {d.status !== "ignored" && (
                      <button type="button" className="btn btn-small" disabled={act.busy} onClick={() => setStatus(d, "ignored")}>
                        {t("settings.netDiscovery.ignore")}
                      </button>
                    )}
                    {d.status !== "new" && (
                      <button type="button" className="btn btn-small" disabled={act.busy} onClick={() => setStatus(d, "new")}>
                        {t("settings.netDiscovery.reset")}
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
  );
}
