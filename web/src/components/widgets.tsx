// SPDX-License-Identifier: AGPL-3.0-only
// Small display widgets shared by the dashboard views.
import { useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { formatValue, usageTone, type Unit } from "../format";

export const RANGES = ["1h", "6h", "24h", "7d", "30d"] as const;
export type Range = (typeof RANGES)[number];

/** State persisted per browser (e.g. the selected range); falls back silently without storage. */
export function useStoredState<T extends string>(key: string, initial: T, allowed?: readonly T[]): [T, (v: T) => void] {
  const [value, setValue] = useState<T>(() => {
    try {
      const v = localStorage.getItem("ironwatch." + key) as T | null;
      if (v && (!allowed || allowed.includes(v))) return v;
    } catch {
      /* storage unavailable */
    }
    return initial;
  });
  const set = (v: T) => {
    setValue(v);
    try {
      localStorage.setItem("ironwatch." + key, v);
    } catch {
      /* storage unavailable */
    }
  };
  return [value, set];
}

export function RangePicker({ value, onChange }: { value: Range; onChange: (r: Range) => void }) {
  const { t } = useTranslation();
  return (
    <div className="segmented" role="group" aria-label={t("range.label")}>
      {RANGES.map((r) => (
        <button key={r} type="button" className={r === value ? "active" : ""} aria-pressed={r === value} onClick={() => onChange(r)}>
          {t(`range.${r}`)}
        </button>
      ))}
    </div>
  );
}

export function Tile(props: { label: string; value: ReactNode; sub?: ReactNode; tone: "ok" | "bad" | "warn" | "neutral"; href?: string }) {
  const body = (
    <div className={`tile tile-${props.tone}`}>
      <div className="tile-value num">{props.value}</div>
      <div className="tile-label">{props.label}</div>
      {props.sub && <div className="tile-sub muted small">{props.sub}</div>}
    </div>
  );
  return props.href ? (
    <a href={props.href} className="tile-link">
      {body}
    </a>
  ) : (
    body
  );
}

/** Horizontal utilisation bar with value label (percent). */
export function UsageBar({ value, label }: { value: number | null | undefined; label?: string }) {
  const { i18n } = useTranslation();
  const tone = usageTone(value);
  const pct = Math.max(0, Math.min(100, value ?? 0));
  if (value === null || value === undefined) return <span className="muted">–</span>;
  return (
    <div className="usage" title={label}>
      <div className="usage-track">
        <div className={`usage-fill usage-${tone}`} style={{ width: `${pct}%` }} />
      </div>
      <span className="usage-value num">{formatValue(i18n.resolvedLanguage, value, "%")}</span>
    </div>
  );
}

/** Tiny line chart for tables (no axes). */
export function Sparkline({ values, width = 120, height = 28, unit }: { values?: (number | null)[]; width?: number; height?: number; unit?: Unit }) {
  const { i18n } = useTranslation();
  const pts = (values ?? []).map((v, i) => [i, v] as const).filter((p): p is readonly [number, number] => p[1] !== null);
  if (pts.length < 2) return <span className="muted small">–</span>;
  const n = (values ?? []).length - 1 || 1;
  const max = Math.max(...pts.map((p) => p[1])) || 1;
  const d = pts.map(([i, v], k) => `${k ? "L" : "M"}${((i / n) * width).toFixed(1)},${(height - 2 - (v / max) * (height - 4)).toFixed(1)}`).join(" ");
  const last = pts[pts.length - 1][1];
  return (
    <svg className="spark" width={width} height={height} viewBox={`0 0 ${width} ${height}`} role="img">
      <title>{unit ? `max ${formatValue(i18n.resolvedLanguage, max, unit)} · ${formatValue(i18n.resolvedLanguage, last, unit)}` : ""}</title>
      <path d={d} fill="none" stroke="currentColor" strokeWidth="1.5" />
    </svg>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="muted small">{children}</p>;
}
