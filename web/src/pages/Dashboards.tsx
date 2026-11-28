// SPDX-License-Identifier: AGPL-3.0-only
import { useCallback, useMemo } from "react";
import { useTranslation } from "react-i18next";
import { api, tr, type DashboardPanel } from "../api";
import { Chart } from "../components/Chart";
import { Empty, RangePicker, RANGES, useStoredState, type Range } from "../components/widgets";
import { useExtensionViews } from "../extViews";
import { formatExtValue, extChartUnit } from "../format";
import { useErrorText } from "../ui";
import { usePoll } from "../usePoll";
import { ExtensionIcon } from "./settings/Extensions";

/** Lists the dashboards of all enabled extensions. */
export function DashboardsIndex() {
  const { t, i18n } = useTranslation();
  const views = useExtensionViews();
  const all = views.extensions.flatMap((x) => x.dashboards.map((d) => ({ x, d })));
  return (
    <section className="card">
      <h1 className="page-title">{t("dashboards.title")}</h1>
      {all.length === 0 ? (
        <Empty>{t("dashboards.none")}</Empty>
      ) : (
        <ul className="dash-list">
          {all.map(({ x, d }) => (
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
        <div className="panel-grid">
          {d.panels.map((p, i) => (
            <Panel key={i} p={p} times={d.times} syncKey={`dash-${ext}-${dash}`} />
          ))}
        </div>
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
