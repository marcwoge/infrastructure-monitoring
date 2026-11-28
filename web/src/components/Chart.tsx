// SPDX-License-Identifier: AGPL-3.0-only
// Time-series chart on top of uPlot (MIT). All series share one time axis (unix seconds).
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { safeLocale } from "../locale"; // before uPlot, which reads navigator.language when loaded
import uPlot from "uplot";
import "uplot/dist/uPlot.min.css";
import { formatValue, PALETTE, type Unit } from "../format";

export type ChartSeries = { label: string; values: (number | null)[]; color?: string };

type Props = {
  times: number[];
  series: ChartSeries[];
  unit: Unit;
  height?: number;
  /** stacked bars (histograms) instead of lines */
  bars?: boolean;
  /** fixed y range maximum, e.g. 100 for percentages */
  yMax?: number;
  /** charts with the same key share the cursor */
  syncKey?: string;
  /** called with the selected time range (drag to zoom) */
  onSelect?: (from: number, to: number) => void;
};

function cssVar(name: string) {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim() || "#888";
}

function timeFormatter(tag: string | undefined) {
  const lang = safeLocale(tag);
  const time = new Intl.DateTimeFormat(lang, { hour: "2-digit", minute: "2-digit" });
  const day = new Intl.DateTimeFormat(lang, { day: "2-digit", month: "2-digit" });
  const dayTime = new Intl.DateTimeFormat(lang, { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });
  return {
    axis: (u: uPlot, splits: number[]) => {
      const span = (u.scales.x.max ?? 0) - (u.scales.x.min ?? 0);
      const f = span > 3 * 86400 ? day : time;
      return splits.map((s) => f.format(new Date(s * 1000)));
    },
    legend: (ts: number) => dayTime.format(new Date(ts * 1000)),
  };
}

export function Chart({ times, series, unit, height = 200, bars, yMax, syncKey, onSelect }: Props) {
  const { t, i18n } = useTranslation();
  const lang = i18n.resolvedLanguage;
  const theme = useThemeKey();
  const el = useRef<HTMLDivElement>(null);
  const plot = useRef<uPlot | null>(null);
  const onSelectRef = useRef(onSelect);
  onSelectRef.current = onSelect;

  useEffect(() => {
    const node = el.current;
    if (!node) return;
    const fmt = timeFormatter(lang);
    const axisColor = cssVar("--text-muted");
    const gridColor = cssVar("--border");
    const colors = series.map((s, i) => s.color ?? PALETTE[i % PALETTE.length]);

    // stacked bars: draw cumulative sums, the largest first, so every segment stays visible
    let data: (number | null)[][] = series.map((s) => s.values);
    let order = series.map((_, i) => i);
    if (bars) {
      const cum: (number | null)[][] = [];
      series.forEach((s, i) => {
        cum.push(s.values.map((v, k) => (v ?? 0) + (i > 0 ? (cum[i - 1][k] ?? 0) : 0)));
      });
      order = series.map((_, i) => series.length - 1 - i);
      data = order.map((i) => cum[i]);
    }

    const opts: uPlot.Options = {
      width: node.clientWidth || 600,
      height,
      cursor: {
        sync: syncKey ? { key: syncKey } : undefined,
        drag: { x: true, y: false, setScale: !onSelectRef.current },
      },
      legend: { live: true },
      scales: {
        x: { time: true },
        y: { range: (_u, min, max) => [Math.min(0, min), yMax ?? (max > 0 ? max * 1.1 : 1)] },
      },
      axes: [
        { stroke: axisColor, grid: { stroke: gridColor, width: 1 }, ticks: { stroke: gridColor }, values: fmt.axis },
        {
          stroke: axisColor,
          grid: { stroke: gridColor, width: 1 },
          ticks: { stroke: gridColor },
          // wide enough for the longest tick label (e.g. "200 Mbit/s")
          size: (_self: uPlot, values: string[] | null) => Math.max(48, ...(values ?? []).map((v) => v.length * 7 + 18)),
          // counts: whole-number ticks only
          incrs: unit === "count" ? [1, 2, 5, 10, 20, 50, 100, 200, 500, 1e3, 2e3, 5e3, 1e4, 2e4, 5e4, 1e5, 1e6] : undefined,
          values: (_u, splits) => splits.map((v) => formatValue(lang, v, unit)),
        },
      ],
      series: [
        { label: t("chart.time"), value: (_u, ts) => (ts == null ? "–" : fmt.legend(ts)) },
        ...order.map((i) => ({
          label: series[i].label,
          stroke: colors[i],
          width: bars ? 0 : 1.5,
          fill: bars ? colors[i] : colors[i] + "14",
          // only points without neighbours are drawn (otherwise a lone sample would be invisible)
          points: {
            show: !bars,
            size: 5,
            fill: colors[i],
            filter: (_u: uPlot, sidx: number) => isolated(data[sidx - 1]),
          },
          spanGaps: false,
          paths: bars ? uPlot.paths.bars!({ size: [0.8, 40], gap: 1 }) : undefined,
          value: (_u: uPlot, _v: number | null, _s: number, idx: number | null) =>
            idx == null ? "–" : formatValue(lang, series[i].values[idx], unit),
        })),
      ],
      hooks: {
        setSelect: [
          (u) => {
            if (!onSelectRef.current || u.select.width < 5) return;
            const from = u.posToVal(u.select.left, "x");
            const to = u.posToVal(u.select.left + u.select.width, "x");
            u.setSelect({ left: 0, top: 0, width: 0, height: 0 }, false);
            onSelectRef.current(from, to);
          },
        ],
      },
    };

    plot.current?.destroy();
    plot.current = new uPlot(opts, [times, ...data] as uPlot.AlignedData, node);

    const ro = new ResizeObserver(() => {
      if (plot.current && node.clientWidth > 0) plot.current.setSize({ width: node.clientWidth, height });
    });
    ro.observe(node);
    return () => {
      ro.disconnect();
      plot.current?.destroy();
      plot.current = null;
    };
  }, [times, series, unit, height, bars, yMax, syncKey, lang, theme]);

  return <div ref={el} className="chart" />;
}

/** Current light/dark theme; charts rebuild when it changes (colors come from CSS variables). */
function useThemeKey() {
  const read = () => document.documentElement.dataset.theme ?? "";
  const [key, setKey] = useState(read);
  useEffect(() => {
    const mo = new MutationObserver(() => setKey(read()));
    mo.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
    return () => mo.disconnect();
  }, []);
  return key;
}

function isolated(values: (number | null)[]): number[] {
  const out: number[] = [];
  values.forEach((v, i) => {
    if (v !== null && (values[i - 1] ?? null) === null && (values[i + 1] ?? null) === null) out.push(i);
  });
  return out;
}
