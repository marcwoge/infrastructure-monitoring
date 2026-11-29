// SPDX-License-Identifier: AGPL-3.0-only
import { useCallback, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { TFunction } from "i18next";
import { api, tr, type CustomDashboard, type DashboardPanel } from "../api";
import { url } from "../base";
import { Chart } from "../components/Chart";
import { Empty, RangePicker, RANGES, useStoredState, type Range } from "../components/widgets";
import { useExtensionViews } from "../extViews";
import { formatExtValue, extChartUnit } from "../format";
import { navigate } from "../router";
import { ErrorBanner, useAction, useErrorText } from "../ui";
import { usePoll } from "../usePoll";
import { ExtensionIcon } from "./settings/Extensions";

/** Lists the user's own and shared dashboards and those of enabled extensions. */
export function DashboardsIndex() {
  const { t, i18n } = useTranslation();
  const views = useExtensionViews();
  const own = usePoll(api.dashboards, 60_000);
  const imp = useAction();
  const fileRef = useRef<HTMLInputElement>(null);
  const [notice, setNotice] = useState<string>();
  const pkg = views.extensions.flatMap((x) => x.dashboards.map((d) => ({ x, d })));
  const list = own.data?.dashboards ?? [];
  const mine = list.filter((d) => d.own);
  const shared = list.filter((d) => !d.own);

  const upload = async (f: File) => {
    setNotice(undefined);
    const r = await imp.run(() => api.importDashboard(f));
    if (!r) return;
    own.refresh();
    setNotice(t(r.deviceIgnored ? "dashboards.importedDevice" : "dashboards.imported", { count: r.dashboards.length }));
    if (r.dashboards.length === 1) navigate(`/dashboards/u/${r.dashboards[0].id}/edit`);
  };

  return (
    <>
      <section className="card">
        <div className="card-head">
          <h1 className="page-title">{t("dashboards.title")}</h1>
          {own.data?.canCreate && (
            <div className="row">
              <button type="button" className="btn" onClick={() => fileRef.current?.click()} disabled={imp.busy}>
                {t("dashboards.import")}
              </button>
              <input
                ref={fileRef}
                type="file"
                accept=".yaml,.yml,.json,application/yaml,application/json,text/yaml"
                hidden
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  e.target.value = "";
                  if (f) void upload(f);
                }}
              />
              <a className="btn btn-primary" href="#/dashboards/new">
                {t("dashboards.new")}
              </a>
            </div>
          )}
        </div>
        <ErrorBanner text={imp.error} />
        {notice && <p className="muted">{notice}</p>}
        <h2>{t("dashboards.mine")}</h2>
        {mine.length === 0 ? <Empty>{t(own.data?.canCreate ? "dashboards.noneOwn" : "dashboards.noneOwnViewer")}</Empty> : <CustomList list={mine} />}
        {shared.length > 0 && (
          <>
            <h2>{t("dashboards.shared")}</h2>
            <CustomList list={shared} />
          </>
        )}
      </section>
      <section className="card">
        <h2>{t("dashboards.packages")}</h2>
        {pkg.length === 0 ? (
          <Empty>{t("dashboards.none")}</Empty>
        ) : (
          <ul className="dash-list">
            {pkg.map(({ x, d }) => (
              <li key={x.id + d.id}>
                <a href={`#/dashboards/${x.id}/${d.id}`} className="dash-link">
                  <ExtensionIcon svg={x.icon} size={28} />
                  <span>
                    <span className="strong">{tr(d.title, i18n.resolvedLanguage)}</span>
                    <span className="muted small"> · {tr(x.name, i18n.resolvedLanguage)}</span>
                  </span>
                </a>
              </li>
            ))}
          </ul>
        )}
      </section>
    </>
  );
}

function CustomList({ list }: { list: CustomDashboard[] }) {
  const { t } = useTranslation();
  return (
    <ul className="dash-list">
      {list.map((d) => (
        <li key={d.id}>
          <a href={`#/dashboards/u/${d.id}`} className="dash-link">
            <span>
              <span className="strong">{d.title}</span>
              <span className="muted small"> · {sharingText(t, d)}</span>
              {!d.own && d.ownerName && <span className="muted small"> · {d.ownerName}</span>}
            </span>
          </a>
        </li>
      ))}
    </ul>
  );
}

export function sharingText(t: TFunction, d: { shared: boolean; tenant: string }): string {
  if (!d.shared) return d.tenant ? t("dashboards.privateTenant", { tenant: d.tenant }) : t("dashboards.private");
  return d.tenant ? t("dashboards.sharedTenant", { tenant: d.tenant }) : t("dashboards.sharedAll");
}

/** A dashboard a user built. */
export function CustomDashboardPage({ id }: { id: number }) {
  const { t } = useTranslation();
  const errorText = useErrorText();
  const [range, setRange] = useStoredState<Range>("dashboard.range", "24h", RANGES);
  const def = usePoll(
    useCallback(() => api.dashboard(id), [id]),
    5 * 60_000,
  );
  const data = usePoll(
    useCallback(() => api.dashboardData(id, range), [id, range]),
    30_000,
  );
  const del = useAction();
  const d = data.data?.range === range && data.data.id === id ? data.data : undefined;
  const meta = def.data;
  const error = def.error ?? (!d ? data.error : undefined);
  const empty = meta !== undefined && (meta.panels?.length ?? 0) === 0;

  return (
    <>
      <div className="toolbar">
        <h1 className="page-title">{meta?.title ?? t("dashboards.title")}</h1>
        {meta && <span className="muted small">{sharingText(t, meta)}</span>}
        <span className="toolbar-spacer" />
        <RangePicker value={range} onChange={setRange} />
        {meta && !empty && !meta.configHidden && (
          <a className="btn" href={url(`/api/v1/dashboards/${id}/export`)} title={t("dashboards.exportHint")}>
            {t("dashboards.export")}
          </a>
        )}
        {meta?.canEdit && (
          <>
            <a className="btn" href={`#/dashboards/u/${id}/edit`}>
              {t("common.edit")}
            </a>
            <button
              type="button"
              className="btn btn-danger"
              disabled={del.busy}
              onClick={() => {
                if (window.confirm(t("dashboards.confirmDelete", { name: meta.title })))
                  void del.run(() => api.deleteDashboard(id)).then(() => navigate("/dashboards"));
              }}
            >
              {t("common.delete")}
            </button>
          </>
        )}
      </div>
      <ErrorBanner text={del.error} />
      {error && <div className="banner-error">{errorText(error)}</div>}
      {empty ? (
        <Empty>{t("dashboards.noPanels")}</Empty>
      ) : !d ? (
        !error && <p className="muted">{t("common.loading")}</p>
      ) : (
        <PanelGrid panels={d.panels} times={d.times} syncKey={`dash-u-${id}`} />
      )}
    </>
  );
}

export function PanelGrid({ panels, times, syncKey }: { panels: DashboardPanel[]; times: number[]; syncKey: string }) {
  return (
    <div className="panel-grid">
      {panels.map((p, i) => (
        <Panel key={i} p={p} times={times} syncKey={syncKey} />
      ))}
    </div>
  );
}

export function DashboardPage({ ext, dash }: { ext: string; dash: string }) {
  const { t, i18n } = useTranslation();
  const lang = i18n.resolvedLanguage;
  const errorText = useErrorText();
  const [range, setRange] = useStoredState<Range>("dashboard.range", "24h", RANGES);
  const fetch = useCallback(() => api.extDashboard(ext, dash, range), [ext, dash, range]);
  const data = usePoll(fetch, 30_000);
  const d = data.data?.range === range && data.data.id === dash ? data.data : undefined;

  return (
    <>
      <div className="toolbar">
        <h1 className="page-title">{d ? tr(d.title, lang) : t("dashboards.title")}</h1>
        <span className="toolbar-spacer" />
        <RangePicker value={range} onChange={setRange} />
      </div>
      {data.error && !d && <div className="banner-error">{errorText(data.error)}</div>}
      {!d ? (
        !data.error && <p className="muted">{t("common.loading")}</p>
      ) : (
        <PanelGrid panels={d.panels} times={d.times} syncKey={`dash-${ext}-${dash}`} />
      )}
    </>
  );
}

function Panel({ p, times, syncKey }: { p: DashboardPanel; times: number[]; syncKey: string }) {
  const { t, i18n } = useTranslation();
  const lang = i18n.resolvedLanguage;
  const series = useMemo(() => (p.series ?? []).map((s) => ({ label: tr(s.name, lang) || "–", values: s.values })), [p, lang]);
  return (
    <section className={`card panel panel-${p.type}`} style={{ gridColumn: p.width > 1 ? "span 2" : undefined }}>
      <h2>{tr(p.title, lang)}</h2>
      {p.error && <p className="error small">{p.error}</p>}
      {p.type === "stat" && <div className="stat-big num">{formatExtValue(lang, p.value, p.unit)}</div>}
      {p.type === "chart" &&
        (series.length === 0 ? <Empty>{t("overview.noData")}</Empty> : <Chart times={times} series={series} unit={extChartUnit(p.unit)} syncKey={syncKey} />)}
      {p.type === "table" &&
        (!p.rows?.length ? (
          <Empty>{t("overview.noData")}</Empty>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  {(p.columns ?? []).map((c) => (
                    <th key={c.field}>{tr(c.label, lang)}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {p.rows.map((r, i) => (
                  <tr key={i}>
                    {(p.columns ?? []).map((c) => {
                      const raw = r[c.field] ?? "";
                      const mapped = c.map?.[raw];
                      return (
                        <td key={c.field} className={c.field === "value" ? "num" : ""}>
                          {mapped !== undefined ? (
                            <span className={`badge ${["online", "ok", "up"].includes(mapped) ? "badge-up" : ["offline", "down", "error"].includes(mapped) ? "badge-down" : ""}`}>
                              {t(`dashboards.state.${mapped}`, { defaultValue: mapped })}
                            </span>
                          ) : c.field === "value" ? (
                            formatExtValue(lang, Number(raw), p.unit)
                          ) : (
                            raw || "–"
                          )}
                        </td>
                      );
                    })}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ))}
    </section>
  );
}
