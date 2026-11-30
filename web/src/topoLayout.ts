// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

/**
 * Layout of the topology map: a deterministic force layout. The same graph always gets the same positions
 * (no randomness: start positions come from a hash of the node ID), so the map looks the same after a reload;
 * pinned nodes stay where they were put and the others arrange around them.
 */

export type LayoutNode = { id: string; group?: string; x?: number; y?: number };
export type LayoutEdge = { from: string; to: string };
export type Point = { x: number; y: number };

/** FNV-1a: a stable 32-bit hash of a string. */
export function hash(s: string): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h >>> 0;
}

const SPACING = 110; // preferred edge length
const GROUP_GAP = 520; // distance between the centres of groups (sites)

export function layout(nodes: LayoutNode[], edges: LayoutEdge[], iterations = 300): Map<string, Point> {
  const ids = nodes.map((n) => n.id);
  const index = new Map(ids.map((id, i) => [id, i]));
  // groups on a grid, in name order
  const groups = [...new Set(nodes.map((n) => n.group ?? ""))].sort();
  const cols = Math.max(1, Math.ceil(Math.sqrt(groups.length)));
  const centre = new Map(groups.map((g, i) => [g, { x: (i % cols) * GROUP_GAP, y: Math.floor(i / cols) * GROUP_GAP }]));

  const n = nodes.length;
  const xs = new Float64Array(n);
  const ys = new Float64Array(n);
  const fixed = new Uint8Array(n);
  const cx = new Float64Array(n);
  const cy = new Float64Array(n);
  nodes.forEach((node, i) => {
    const c = centre.get(node.group ?? "")!;
    cx[i] = c.x;
    cy[i] = c.y;
    if (node.x !== undefined && node.y !== undefined) {
      xs[i] = node.x;
      ys[i] = node.y;
      fixed[i] = 1;
      return;
    }
    const h = hash(node.id);
    const angle = ((h & 0xffff) / 0x10000) * 2 * Math.PI;
    const radius = 40 + ((h >>> 16) / 0x10000) * 200;
    xs[i] = c.x + Math.cos(angle) * radius;
    ys[i] = c.y + Math.sin(angle) * radius;
  });
  const links: [number, number][] = [];
  for (const e of edges) {
    const a = index.get(e.from);
    const b = index.get(e.to);
    if (a !== undefined && b !== undefined && a !== b) links.push([a, b]);
  }

  const fx = new Float64Array(n);
  const fy = new Float64Array(n);
  // large maps: fewer rounds (the repulsion is quadratic)
  const rounds = n > 600 ? Math.min(iterations, 80) : iterations;
  for (let it = 0; it < rounds; it++) {
    const temp = 30 * (1 - it / rounds) + 1; // maximum step, cooling down
    fx.fill(0);
    fy.fill(0);
    for (let i = 0; i < n; i++) {
      for (let j = i + 1; j < n; j++) {
        let dx = xs[i] - xs[j];
        let dy = ys[i] - ys[j];
        let d2 = dx * dx + dy * dy;
        if (d2 < 0.01) {
          // same spot: push apart along a direction derived from the indexes
          dx = ((i * 7 + j * 13) % 11) - 5 + 0.5;
          dy = ((i * 3 + j * 5) % 7) - 3 + 0.5;
          d2 = dx * dx + dy * dy;
        }
        if (d2 > 9 * SPACING * SPACING * 4) continue; // far apart: no effect
        const f = (SPACING * SPACING) / d2;
        fx[i] += dx * f;
        fy[i] += dy * f;
        fx[j] -= dx * f;
        fy[j] -= dy * f;
      }
    }
    for (const [a, b] of links) {
      const dx = xs[b] - xs[a];
      const dy = ys[b] - ys[a];
      const d = Math.sqrt(dx * dx + dy * dy) || 1;
      const f = (d - SPACING) / d / 2;
      fx[a] += dx * f;
      fy[a] += dy * f;
      fx[b] -= dx * f;
      fy[b] -= dy * f;
    }
    for (let i = 0; i < n; i++) {
      if (fixed[i]) continue;
      // keep each group around its centre
      fx[i] += (cx[i] - xs[i]) * 0.02;
      fy[i] += (cy[i] - ys[i]) * 0.02;
      const len = Math.sqrt(fx[i] * fx[i] + fy[i] * fy[i]);
      const step = len > temp ? temp / len : 1;
      xs[i] += fx[i] * step;
      ys[i] += fy[i] * step;
    }
  }
  const out = new Map<string, Point>();
  nodes.forEach((node, i) => out.set(node.id, { x: Math.round(xs[i] * 10) / 10, y: Math.round(ys[i] * 10) / 10 }));
  return out;
}

/** The bounding box of points (with a margin), for "fit to screen". */
export function bounds(points: Iterable<Point>, margin = 60): { x: number; y: number; w: number; h: number } {
  let minX = Infinity;
  let minY = Infinity;
  let maxX = -Infinity;
  let maxY = -Infinity;
  for (const p of points) {
    minX = Math.min(minX, p.x);
    minY = Math.min(minY, p.y);
    maxX = Math.max(maxX, p.x);
    maxY = Math.max(maxY, p.y);
  }
  if (minX === Infinity) return { x: -200, y: -200, w: 400, h: 400 };
  return { x: minX - margin, y: minY - margin, w: maxX - minX + 2 * margin, h: maxY - minY + 2 * margin };
}

/** Zooms by factor around a point (screen coordinates) of a view {x, y, k}: world = (screen - x) / k. */
export function zoomAt(view: { x: number; y: number; k: number }, px: number, py: number, factor: number) {
  const k = Math.min(4, Math.max(0.1, view.k * factor));
  const f = k / view.k;
  return { k, x: px - (px - view.x) * f, y: py - (py - view.y) * f };
}

export type FilterNode = { id: string; kind: string; tenant?: string; site?: string; type?: string };
export type Filter = { tenant: string; site: string; type: string }; // "" = all

/** The type a node is filtered by: the system's OS, "neighbor" or "external". */
export const nodeType = (n: FilterNode) => (n.kind === "system" ? n.type || "other" : n.kind);

/**
 * Applies the filters: nodes that match, plus anonymous nodes of other tenants linked to one (they carry no
 * tenant or site), and the edges between what is left.
 */
export function filterGraph<N extends FilterNode, E extends LayoutEdge>(nodes: N[], edges: E[], f: Filter): { nodes: N[]; edges: E[] } {
  const match = (n: N) =>
    n.kind !== "external" && (!f.tenant || n.tenant === f.tenant) && (!f.site || n.site === f.site) && (!f.type || nodeType(n) === f.type);
  const keep = new Set(nodes.filter(match).map((n) => n.id));
  const byId = new Map(nodes.map((n) => [n.id, n]));
  for (const e of edges) {
    for (const [a, b] of [
      [e.from, e.to],
      [e.to, e.from],
    ]) {
      if (keep.has(a) && byId.get(b)?.kind === "external") keep.add(b);
    }
  }
  return { nodes: nodes.filter((n) => keep.has(n.id)), edges: edges.filter((e) => keep.has(e.from) && keep.has(e.to)) };
}

/**
 * What the layout depends on: node IDs with their pins and site, and the edges. Equal keys give equal layouts, so a
 * poll that only changes states does not lay the map out again.
 */
export function layoutKey(nodes: (LayoutNode & { site?: string })[], edges: LayoutEdge[]): string {
  const n = nodes.map((x) => `${x.id}@${x.site ?? ""}${x.x !== undefined ? `:${x.x},${x.y}` : ""}`).sort();
  const e = edges.map((x) => `${x.from}>${x.to}`).sort();
  return `${n.join("|")}#${e.join("|")}`;
}
