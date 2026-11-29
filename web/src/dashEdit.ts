// SPDX-License-Identifier: AGPL-3.0-only
// Editing logic of user dashboards, kept free of React and imports so it can be tested with `node --test`.
// Panels use the panel model of extension package dashboards; guided panels carry the editor's choices and the
// server derives their queries.

export type Text = Record<string, string>;
export type PanelType = "chart" | "stat" | "table";
export type Agg = "" | "avg" | "max" | "min" | "sum";

export type GuidedPanel = { metric: string; hosts?: string[]; agg?: Agg };
export type SeriesDef = { name?: Text; query: string; label?: string };
export type ColumnDef = { label: Text; field: string; map?: Text };

export type PanelDef = {
  title: Text;
  type: PanelType;
  unit?: string;
  width?: number;
  series?: SeriesDef[];
  query?: string;
  columns?: ColumnDef[];
  guided?: GuidedPanel;
};

export type MetricRef = { id: string; name: Text; unit?: string };

export const PANEL_TYPES: readonly PanelType[] = ["chart", "stat", "table"];
export const AGGS: readonly Agg[] = ["", "avg", "max", "min", "sum"];
export const MAX_PANELS = 40;

/**
 * Sets the text of one language. While the English text is missing or was taken over from this language, it
 * follows the typed text (the English fallback); an English text of its own stays. Empty texts are dropped.
 */
export function setText(t: Text | undefined, lang: string, value: string): Text {
  const prev = t ?? {};
  const next: Text = { ...prev, [lang]: value };
  if (lang !== "en" && (!prev.en || prev.en === prev[lang])) next.en = value;
  for (const k of Object.keys(next)) if (!next[k]) delete next[k];
  return next;
}

export function textOf(t: Text | undefined, lang: string): string {
  if (!t) return "";
  return t[lang] || t.en || Object.values(t)[0] || "";
}

export function defaultColumns(): ColumnDef[] {
  return [
    { label: { en: "System", de: "System" }, field: "host" },
    { label: { en: "Value", de: "Wert" }, field: "value" },
  ];
}

/** A new panel; guided with the first metric when one is given. */
export function newPanel(type: PanelType, metric?: string): PanelDef {
  if (metric) return { title: {}, type, width: type === "chart" ? 2 : 1, guided: { metric } };
  return advancedShape({ title: {}, type, width: type === "chart" ? 2 : 1 });
}

/** Gives an advanced panel the fields its type needs (series, query, columns). */
function advancedShape(p: PanelDef): PanelDef {
  const query = p.query ?? p.series?.[0]?.query ?? "";
  const base: PanelDef = { title: p.title, type: p.type, width: p.width, unit: p.unit };
  if (p.type === "chart") return { ...base, series: p.series?.length ? p.series : [{ query }] };
  if (p.type === "stat") return { ...base, query };
  return { ...base, query, columns: p.columns?.length ? p.columns : defaultColumns() };
}

/** Switches a panel to the advanced editor, keeping the queries the server derived for a guided panel. */
export function toAdvanced(p: PanelDef): PanelDef {
  const { guided: _guided, ...rest } = p;
  return advancedShape(rest);
}

/** Switches a panel to the guided editor (its queries are derived again by the server). */
export function toGuided(p: PanelDef, metric: string): PanelDef {
  return { title: {}, type: p.type, width: p.width, guided: { metric } };
}

export function changeType(p: PanelDef, type: PanelType): PanelDef {
  if (p.guided) return { ...p, type };
  return advancedShape({ ...p, type });
}

/**
 * Picks another metric. A title that is still the old metric's name (set by the server in every language) follows
 * the new metric; a title the user typed stays.
 */
export function changeMetric(p: PanelDef, metric: string, metrics: MetricRef[]): PanelDef {
  const old = metrics.find((m) => m.id === p.guided?.metric);
  const entries = Object.entries(p.title).filter(([, v]) => v);
  const autoTitle = entries.length === 0 || (old !== undefined && entries.every(([k, v]) => old.name[k] === v));
  return { ...p, title: autoTitle ? {} : p.title, guided: { ...p.guided, metric } };
}

/** Drops chosen systems that can no longer be picked (e.g. after choosing another tenant). */
export function keepHosts(panels: PanelDef[], allowed: string[]): PanelDef[] {
  const ok = new Set(allowed);
  return panels.map((p) => {
    const hosts = p.guided?.hosts;
    if (!p.guided || !hosts?.length || hosts.every((h) => ok.has(h))) return p;
    return { ...p, guided: { ...p.guided, hosts: hosts.filter((h) => ok.has(h)) } };
  });
}

export function movePanel<T>(list: T[], i: number, delta: number): T[] {
  const j = i + delta;
  if (j < 0 || j >= list.length) return list;
  const next = list.slice();
  [next[i], next[j]] = [next[j], next[i]];
  return next;
}

/** The panel as sent to the server: guided panels only with their choices, advanced ones without empty parts. */
export function forSave(p: PanelDef): PanelDef {
  const width = p.width === 2 ? 2 : 1;
  if (p.guided) {
    const g: GuidedPanel = { metric: p.guided.metric };
    if (p.guided.hosts?.length) g.hosts = p.guided.hosts;
    if (p.guided.agg) g.agg = p.guided.agg;
    return { title: p.title, type: p.type, width, guided: g };
  }
  const out: PanelDef = { title: p.title, type: p.type, width };
  if (p.unit?.trim()) out.unit = p.unit.trim();
  if (p.type === "chart") {
    out.series = (p.series ?? [])
      .filter((s) => s.query.trim())
      .map((s) => {
        const d: SeriesDef = { query: s.query.trim() };
        if (s.name && Object.keys(s.name).length) d.name = s.name;
        if (s.label?.trim()) d.label = s.label.trim();
        return d;
      });
  } else {
    out.query = (p.query ?? "").trim();
  }
  if (p.type === "table") out.columns = (p.columns ?? []).filter((c) => c.field.trim()).map((c) => ({ ...c, field: c.field.trim() }));
  return out;
}

/** A problem the editor can point out before saving ("metric", "query", "series", "columns"), or undefined. */
export function panelProblem(p: PanelDef): string | undefined {
  if (p.guided) return p.guided.metric ? undefined : "metric";
  const s = forSave(p);
  if (s.type === "chart") return s.series?.length ? undefined : "series";
  if (!s.query) return "query";
  if (s.type === "table" && !s.columns?.length) return "columns";
  return undefined;
}
