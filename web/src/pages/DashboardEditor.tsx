// SPDX-License-Identifier: AGPL-3.0-only
// Editor of user dashboards: panels in the format of extension package dashboards, picked with a guided editor
// (system, metric, aggregation) or written as queries (MetricsQL/PromQL).
import { useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, type DashboardData, type DashboardInput, type DashboardMeta, type Host } from "../api";
import { RangePicker, RANGES, useStoredState, type Range } from "../components/widgets";
import {
  AGGS,
  changeMetric,
  changeType,
  defaultColumns,
  forSave,
  MAX_PANELS,
  keepHosts,
  movePanel,
  newPanel,
  PANEL_TYPES,
  panelProblem,
  setText,
  textOf,
  toAdvanced,
  toGuided,
  type Agg,
  type MetricRef,
  type PanelDef,
  type PanelType,
} from "../dashEdit";
import { navigate } from "../router";
import { ErrorBanner, Field, useAction, useErrorText } from "../ui";
import { PanelGrid } from "./Dashboards";

const UNITS = ["%", "bps", "s", "bytes", "count", "duration"];

export function DashboardEditor({ id }: { id?: number }) {
  const { t, i18n } = useTranslation();
  const lang = i18n.resolvedLanguage ?? "en";
  const errorText = useErrorText();
  const [meta, setMeta] = useState<DashboardMeta>();
  const [hosts, setHosts] = useState<Host[]>([]);
  const [loadError, setLoadError] = useState<string>();
  const [loaded, setLoaded] = useState(id === undefined);
  const [title, setTitle] = useState("");
  const [tenant, setTenant] = useState("");
  const [shared, setShared] = useState(false);
  const [panels, setPanels] = useState<PanelDef[]>([]);
  const [range, setRange] = useStoredState<Range>("dashboard.range", "24h", RANGES);
  const [preview, setPreview] = useState<DashboardData>();
  const save = useAction();
  const prev = useAction();

  useEffect(() => {
    api.dashboardMeta().then(setMeta, (e) => setLoadError(errorText(e)));
    api.hosts().then((r) => setHosts(r.hosts), () => setHosts([]));
    if (id === undefined) return;
    api.dashboard(id).then(
      (d) => {
        if (!d.canEdit) {
          navigate(`/dashboards/u/${id}`);
          return;
        }
        setTitle(d.title);
        setTenant(d.tenant);
        setShared(d.shared);
        setPanels(d.panels ?? []);
        setLoaded(true);
      },
      (e) => setLoadError(errorText(e)),
    );
  }, [id]);

  const input = (): DashboardInput => ({ title, tenant, shared, panels: panels.map(forSave) });
  const metrics = meta?.metrics ?? [];
  const firstMetric = metrics[0]?.id;
  const hostsOf = (tn: string) => [...new Set(hosts.filter((h) => !tn || h.tenant === tn).map((h) => h.host))].sort((a, b) => a.localeCompare(b));
  const hostNames = useMemo(() => hostsOf(tenant), [hosts, tenant]);
  // systems chosen for another tenant can no longer be picked: drop them
  const changeTenant = (tn: string) => {
    setTenant(tn);
    if (hosts.length > 0) setPanels((ps) => keepHosts(ps, hostsOf(tn)));
  };
  const problems = panels.map(panelProblem);
  const update = (i: number, p: PanelDef) => setPanels((ps) => ps.map((x, j) => (j === i ? p : x)));

  const onSave = async () => {
    const d = await save.run(() => api.saveDashboard(id, input()));
    if (d) navigate(`/dashboards/u/${d.id}`);
  };
  const onPreview = async () => {
    const d = await prev.run(() => api.previewDashboard({ ...input(), title: title || "preview" }, range));
    if (d) setPreview(d);
  };

  if (loadError) return <div className="banner-error">{loadError}</div>;
  if (!loaded || !meta) return <p className="muted">{t("common.loading")}</p>;

  return (
    <>
      <div className="toolbar">
        <h1 className="page-title">{id ? t("dashboards.editTitle") : t("dashboards.new")}</h1>
        <span className="toolbar-spacer" />
        <a className="btn" href={id ? `#/dashboards/u/${id}` : "#/dashboards"}>
          {t("common.cancel")}
        </a>
        <button type="button" className="btn btn-primary" disabled={save.busy || problems.some(Boolean)} onClick={() => void onSave()}>
          {t("common.save")}
        </button>
      </div>
      <ErrorBanner text={save.error} />

      <section className="card">
        <div className="form-grid">
          <Field label={t("dashboards.fieldTitle")} error={save.field === "title" ? save.error : undefined}>
            <input value={title} maxLength={120} onChange={(e) => setTitle(e.target.value)} />
          </Field>
          <Field label={t("dashboards.fieldTenant")} hint={t("dashboards.tenantHint")} error={save.field === "tenant" ? save.error : undefined}>
            <select value={tenant} onChange={(e) => changeTenant(e.target.value)}>
              <option value="">{meta.allTenants ? t("dashboards.allTenants") : t("dashboards.myTenants")}</option>
              {meta.tenants.map((x) => (
                <option key={x.slug} value={x.slug}>
                  {x.name}
                </option>
              ))}
            </select>
          </Field>
          <Field label={t("dashboards.fieldSharing")} hint={shared ? (tenant ? t("dashboards.sharedTenantHint") : t("dashboards.sharedAllHint")) : t("dashboards.privateHint")}>
            <span className="row">
              <input type="checkbox" checked={shared} onChange={(e) => setShared(e.target.checked)} />
              <span>{t("dashboards.share")}</span>
            </span>
          </Field>
        </div>
      </section>

      {panels.map((p, i) => (
        <PanelEditor
          key={i}
          p={p}
          index={i}
          count={panels.length}
          lang={lang}
          metrics={metrics}
          hostNames={hostNames}
          problem={problems[i]}
          onChange={(np) => update(i, np)}
          onMove={(delta) => setPanels((ps) => movePanel(ps, i, delta))}
          onRemove={() => setPanels((ps) => ps.filter((_, j) => j !== i))}
        />
      ))}

      <section className="card">
        <div className="row">
          <span className="muted">{t("dashboards.addPanel")}</span>
          {PANEL_TYPES.map((type) => (
            <button
              key={type}
              type="button"
              className="btn"
              disabled={panels.length >= MAX_PANELS}
              onClick={() => setPanels((ps) => [...ps, newPanel(type, firstMetric)])}
            >
              {t(`dashboards.type.${type}`)}
            </button>
          ))}
        </div>
      </section>

      <section className="card">
        <div className="card-head">
          <h2>{t("dashboards.preview")}</h2>
          <div className="row">
            <RangePicker value={range} onChange={setRange} />
            <button type="button" className="btn" disabled={prev.busy || panels.length === 0 || problems.some(Boolean)} onClick={() => void onPreview()}>
              {t("dashboards.runPreview")}
            </button>
          </div>
        </div>
        <ErrorBanner text={prev.error} />
        {preview && <PanelGrid panels={preview.panels} times={preview.times} syncKey="dash-preview" />}
      </section>
    </>
  );
}

function PanelEditor(props: {
  p: PanelDef;
  index: number;
  count: number;
  lang: string;
  metrics: MetricRef[];
  hostNames: string[];
  problem?: string;
  onChange: (p: PanelDef) => void;
  onMove: (delta: number) => void;
  onRemove: () => void;
}) {
  const { t } = useTranslation();
  const { p, lang, metrics, onChange } = props;
  const guided = p.guided !== undefined;
  const metric = metrics.find((m) => m.id === p.guided?.metric);

  return (
    <section className="card dash-edit-panel">
      <div className="card-head">
        <h2>
          {t("dashboards.panel", { n: props.index + 1 })}
          {props.problem && <span className="field-error small"> · {t(`dashboards.problem.${props.problem}`)}</span>}
        </h2>
        <div className="row">
          <button type="button" className="btn btn-small" disabled={props.index === 0} onClick={() => props.onMove(-1)} aria-label={t("dashboards.moveUp")}>
            ↑
          </button>
          <button
            type="button"
            className="btn btn-small"
            disabled={props.index === props.count - 1}
            onClick={() => props.onMove(1)}
            aria-label={t("dashboards.moveDown")}
          >
            ↓
          </button>
          <button type="button" className="btn btn-small btn-danger" onClick={props.onRemove}>
            {t("common.delete")}
          </button>
        </div>
      </div>
      <div className="form-grid">
        <Field label={t("dashboards.fieldPanelType")}>
          <select value={p.type} onChange={(e) => onChange(changeType(p, e.target.value as PanelType))}>
            {PANEL_TYPES.map((type) => (
              <option key={type} value={type}>
                {t(`dashboards.type.${type}`)}
              </option>
            ))}
          </select>
        </Field>
        <Field label={t("dashboards.fieldWidth")}>
          <select value={p.width === 2 ? "2" : "1"} onChange={(e) => onChange({ ...p, width: Number(e.target.value) })}>
            <option value="1">{t("dashboards.widthHalf")}</option>
            <option value="2">{t("dashboards.widthFull")}</option>
          </select>
        </Field>
        <Field label={t("dashboards.fieldPanelTitle")} hint={guided ? t("dashboards.titleHint") : undefined}>
          <input
            value={textOf(p.title, lang)}
            placeholder={guided && metric ? textOf(metric.name, lang) : ""}
            onChange={(e) => onChange({ ...p, title: setText(p.title, lang, e.target.value) })}
          />
        </Field>
        <Field label={t("dashboards.fieldMode")}>
          <select
            value={guided ? "guided" : "advanced"}
            onChange={(e) => onChange(e.target.value === "guided" ? toGuided(p, metrics[0]?.id ?? "") : toAdvanced(p))}
          >
            <option value="guided">{t("dashboards.modeGuided")}</option>
            <option value="advanced">{t("dashboards.modeAdvanced")}</option>
          </select>
        </Field>
      </div>

      {guided ? (
        <div className="form-grid">
          <Field label={t("dashboards.fieldMetric")}>
            <select value={p.guided?.metric ?? ""} onChange={(e) => onChange(changeMetric(p, e.target.value, metrics))}>
              {metrics.map((m) => (
                <option key={m.id} value={m.id}>
                  {textOf(m.name, lang)}
                </option>
              ))}
            </select>
          </Field>
          <Field label={t("dashboards.fieldAgg")} hint={p.type === "stat" && !p.guided?.agg ? t("dashboards.aggStatHint") : undefined}>
            <select value={p.guided?.agg ?? ""} onChange={(e) => onChange({ ...p, guided: { ...p.guided!, agg: e.target.value as Agg } })}>
              {AGGS.map((a) => (
                <option key={a} value={a}>
                  {t(`dashboards.agg.${a || "none"}`)}
                </option>
              ))}
            </select>
          </Field>
          <Field label={t("dashboards.fieldSystems")} hint={t("dashboards.systemsHint")}>
            <select
              multiple
              size={Math.min(8, Math.max(3, props.hostNames.length))}
              value={p.guided?.hosts ?? []}
              onChange={(e) => onChange({ ...p, guided: { ...p.guided!, hosts: [...e.target.selectedOptions].map((o) => o.value) } })}
            >
              {props.hostNames.map((h) => (
                <option key={h} value={h}>
                  {h}
                </option>
              ))}
            </select>
          </Field>
        </div>
      ) : (
        <AdvancedFields p={p} lang={lang} onChange={onChange} />
      )}
    </section>
  );
}

function AdvancedFields({ p, lang, onChange }: { p: PanelDef; lang: string; onChange: (p: PanelDef) => void }) {
  const { t } = useTranslation();
  const series = p.series ?? [];
  const columns = p.columns ?? [];
  return (
    <>
      <p className="muted small">{t("dashboards.queryHint")}</p>
      <div className="form-grid">
        <Field label={t("dashboards.fieldUnit")}>
          <input list="dash-units" value={p.unit ?? ""} onChange={(e) => onChange({ ...p, unit: e.target.value })} />
        </Field>
      </div>
      <datalist id="dash-units">
        {UNITS.map((u) => (
          <option key={u} value={u} />
        ))}
      </datalist>
      {p.type === "chart" ? (
        <>
          {series.map((s, i) => (
            <div className="form-grid" key={i}>
              <Field label={t("dashboards.fieldQuery")}>
                <textarea
                  rows={3}
                  value={s.query}
                  spellCheck={false}
                  onChange={(e) => onChange({ ...p, series: series.map((x, j) => (j === i ? { ...x, query: e.target.value } : x)) })}
                />
              </Field>
              <Field label={t("dashboards.fieldSeriesName")}>
                <input
                  value={textOf(s.name, lang)}
                  onChange={(e) => onChange({ ...p, series: series.map((x, j) => (j === i ? { ...x, name: setText(x.name, lang, e.target.value) } : x)) })}
                />
              </Field>
              <Field label={t("dashboards.fieldSeriesLabel")} hint={t("dashboards.seriesLabelHint")}>
                <input
                  value={s.label ?? ""}
                  onChange={(e) => onChange({ ...p, series: series.map((x, j) => (j === i ? { ...x, label: e.target.value } : x)) })}
                />
              </Field>
              {series.length > 1 && (
                <div>
                  <button type="button" className="btn btn-small btn-danger" onClick={() => onChange({ ...p, series: series.filter((_, j) => j !== i) })}>
                    {t("dashboards.removeSeries")}
                  </button>
                </div>
              )}
            </div>
          ))}
          <button type="button" className="btn btn-small" disabled={series.length >= 10} onClick={() => onChange({ ...p, series: [...series, { query: "" }] })}>
            {t("dashboards.addSeries")}
          </button>
        </>
      ) : (
        <Field label={t("dashboards.fieldQuery")}>
          <textarea rows={3} value={p.query ?? ""} spellCheck={false} onChange={(e) => onChange({ ...p, query: e.target.value })} />
        </Field>
      )}
      {p.type === "table" && (
        <>
          <h3>{t("dashboards.columns")}</h3>
          {columns.map((c, i) => (
            <div className="form-grid" key={i}>
              <Field label={t("dashboards.fieldColumnLabel")}>
                <input
                  value={textOf(c.label, lang)}
                  onChange={(e) => onChange({ ...p, columns: columns.map((x, j) => (j === i ? { ...x, label: setText(x.label, lang, e.target.value) } : x)) })}
                />
              </Field>
              <Field label={t("dashboards.fieldColumnField")} hint={t("dashboards.columnFieldHint")}>
                <input value={c.field} onChange={(e) => onChange({ ...p, columns: columns.map((x, j) => (j === i ? { ...x, field: e.target.value } : x)) })} />
              </Field>
              <div>
                <button type="button" className="btn btn-small btn-danger" onClick={() => onChange({ ...p, columns: columns.filter((_, j) => j !== i) })}>
                  {t("dashboards.removeColumn")}
                </button>
              </div>
            </div>
          ))}
          <div className="row">
            <button
              type="button"
              className="btn btn-small"
              disabled={columns.length >= 12}
              onClick={() => onChange({ ...p, columns: [...columns, { label: {}, field: "" }] })}
            >
              {t("dashboards.addColumn")}
            </button>
            {columns.length === 0 && (
              <button type="button" className="btn btn-small" onClick={() => onChange({ ...p, columns: defaultColumns() })}>
                {t("dashboards.defaultColumns")}
              </button>
            )}
          </div>
        </>
      )}
    </>
  );
}
