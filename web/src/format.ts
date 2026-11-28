// SPDX-License-Identifier: AGPL-3.0-only
// Number and unit formatting for charts and tables (locale-aware).

import { safeLocale } from "./locale";

export type Unit = "%" | "bps" | "s" | "count" | "bytes" | "rps";

const nf = (lang: string | undefined, digits: number) =>
  new Intl.NumberFormat(safeLocale(lang), { maximumFractionDigits: digits, minimumFractionDigits: 0 });

function scaled(lang: string | undefined, v: number, base: number, units: string[]) {
  let i = 0;
  let x = Math.abs(v);
  // switch units at 1000 also for binary units ("0.98 TiB" instead of "1,007 GiB")
  while (x >= 1000 && i < units.length - 1) {
    x /= base;
    i++;
  }
  return `${nf(lang, x < 10 && i > 0 ? 1 : 0).format(Math.sign(v) * x)} ${units[i]}`;
}

export function formatValue(lang: string | undefined, v: number | null | undefined, unit: Unit): string {
  if (v === null || v === undefined || Number.isNaN(v)) return "–";
  switch (unit) {
    case "%":
      return `${nf(lang, v < 10 ? 1 : 0).format(v)} %`;
    case "bps":
      return scaled(lang, v, 1000, ["bit/s", "kbit/s", "Mbit/s", "Gbit/s", "Tbit/s"]);
    case "bytes":
      return scaled(lang, v, 1024, ["B", "KiB", "MiB", "GiB", "TiB", "PiB"]);
    case "rps":
      return `${nf(lang, v < 10 ? 2 : 0).format(v)} /s`;
    case "s":
      return v < 1 ? `${nf(lang, 0).format(v * 1000)} ms` : `${nf(lang, 2).format(v)} s`;
    default:
      return nf(lang, 0).format(v);
  }
}

/** Compact duration such as "12 d 3 h" or "5 min". */
export function formatDuration(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined || seconds < 0) return "–";
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  if (d > 0) return `${d} d ${h} h`;
  if (h > 0) return `${h} h ${m} min`;
  return `${m} min`;
}

/** Tone of a utilisation value for bars and badges. */
export function usageTone(v: number | null | undefined, warn = 80, bad = 90): "ok" | "warn" | "bad" | "neutral" {
  if (v === null || v === undefined) return "neutral";
  if (v >= bad) return "bad";
  if (v >= warn) return "warn";
  return "ok";
}

/** Fixed palette that reads well on light and dark backgrounds. */
export const PALETTE = ["#2563eb", "#0d9488", "#d97706", "#db2777", "#7c3aed", "#65a30d", "#0891b2", "#dc2626"];

/** Chart unit for extension units (unknown units are shown as plain numbers). */
export function extChartUnit(unit: string | undefined): Unit {
  return unit === "%" || unit === "bps" || unit === "s" || unit === "bytes" ? unit : "count";
}

/**
 * Formats a value of an extension view. Besides the chart units it knows
 * "duration" (seconds → "3 d 4 h"), "map:1=online,0=offline" and free units like "dB".
 */
export function formatExtValue(lang: string | undefined, v: number | string | null | undefined, unit?: string): string {
  if (v === null || v === undefined || v === "") return "–";
  if (typeof v === "string") return v;
  if (Number.isNaN(v)) return "–";
  if (!unit) return new Intl.NumberFormat(safeLocale(lang), { maximumFractionDigits: 2 }).format(v);
  if (unit === "duration") return formatDuration(v);
  if (unit.startsWith("map:")) {
    for (const pair of unit.slice(4).split(",")) {
      const [k, label] = pair.split("=");
      if (Number(k) === v) return label;
    }
    return String(v);
  }
  if (["%", "bps", "s", "bytes", "count"].includes(unit)) return formatValue(lang, v, unit as Unit);
  return `${new Intl.NumberFormat(safeLocale(lang), { maximumFractionDigits: 1 }).format(v)} ${unit}`;
}
