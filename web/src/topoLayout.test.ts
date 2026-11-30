// SPDX-License-Identifier: AGPL-3.0-only
// Run with `npm test` (node --test; Node strips the types).
import assert from "node:assert/strict";
import { test } from "node:test";
import { bounds, filterGraph, hash, layout, layoutKey, zoomAt } from "./topoLayout.ts";

const nodes = [
  { id: "sys:acme/sw-core", group: "hq" },
  { id: "sys:acme/web1", group: "hq" },
  { id: "sys:acme/web2", group: "hq" },
  { id: "sys:acme/db1", group: "hq" },
  { id: "sys:acme/sw-branch", group: "branch" },
  { id: "nb:acme/printer", group: "branch" },
];
const edges = [
  { from: "sys:acme/sw-core", to: "sys:acme/web1" },
  { from: "sys:acme/sw-core", to: "sys:acme/web2" },
  { from: "sys:acme/sw-core", to: "sys:acme/db1" },
  { from: "sys:acme/sw-branch", to: "nb:acme/printer" },
  { from: "sys:acme/sw-core", to: "sys:acme/sw-branch" },
];
const dist = (a: { x: number; y: number }, b: { x: number; y: number }) => Math.hypot(a.x - b.x, a.y - b.y);

test("the same graph gets the same layout (stable across reloads)", () => {
  assert.deepEqual([...layout(nodes, edges)], [...layout(nodes, edges)]);
  // the order the server lists nodes in does not matter for positions… of the same set
  const a = layout(nodes, edges);
  assert.equal(a.size, nodes.length);
  for (const p of a.values()) assert.ok(Number.isFinite(p.x) && Number.isFinite(p.y));
});

test("pinned nodes stay put, the rest arranges around them", () => {
  const pinned = nodes.map((n) => (n.id === "sys:acme/sw-core" ? { ...n, x: 500, y: -300 } : n));
  const p = layout(pinned, edges);
  assert.deepEqual(p.get("sys:acme/sw-core"), { x: 500, y: -300 });
  assert.ok(dist(p.get("sys:acme/web1")!, { x: 500, y: -300 }) < 400);
});

test("linked nodes end up closer than unlinked ones, nodes do not overlap", () => {
  const p = layout(nodes, edges);
  assert.ok(dist(p.get("sys:acme/sw-branch")!, p.get("nb:acme/printer")!) < dist(p.get("sys:acme/web1")!, p.get("nb:acme/printer")!));
  const list = [...p.values()];
  for (let i = 0; i < list.length; i++) for (let j = i + 1; j < list.length; j++) assert.ok(dist(list[i], list[j]) > 30);
});

test("helpers", () => {
  assert.equal(hash("abc"), hash("abc"));
  assert.notEqual(hash("abc"), hash("abd"));
  assert.deepEqual(bounds([{ x: 0, y: 0 }, { x: 100, y: 50 }], 10), { x: -10, y: -10, w: 120, h: 70 });
  assert.deepEqual(bounds([]), { x: -200, y: -200, w: 400, h: 400 });
  // zooming keeps the point under the cursor in place
  const v = zoomAt({ x: 0, y: 0, k: 1 }, 100, 100, 2);
  assert.deepEqual(v, { k: 2, x: -100, y: -100 });
  assert.equal(zoomAt({ x: 0, y: 0, k: 4 }, 0, 0, 2).k, 4);
});

test("filters keep matching nodes, their anonymous neighbours and the edges between them", () => {
  const ns = [
    { id: "a", kind: "system", tenant: "acme", site: "hq", type: "linux" },
    { id: "b", kind: "system", tenant: "acme", site: "branch", type: "network" },
    { id: "c", kind: "neighbor", tenant: "acme", site: "hq" },
    { id: "x", kind: "external" },
    { id: "y", kind: "external" },
  ];
  const es = [
    { from: "a", to: "b" },
    { from: "a", to: "c" },
    { from: "a", to: "x" },
    { from: "b", to: "y" },
  ];
  const r = filterGraph(ns, es, { tenant: "", site: "hq", type: "" });
  assert.deepEqual(r.nodes.map((n) => n.id), ["a", "c", "x"]);
  assert.deepEqual(r.edges, [es[1], es[2]]);
  assert.deepEqual(filterGraph(ns, es, { tenant: "", site: "", type: "neighbor" }).nodes.map((n) => n.id), ["c"]);
  assert.equal(filterGraph(ns, es, { tenant: "", site: "", type: "" }).nodes.length, 5);
});

test("the layout key ignores states and order, but not pins, sites or edges", () => {
  const ns = [
    { id: "a", site: "hq", status: "ok" },
    { id: "b", site: "hq", status: "ok" },
  ];
  const es = [{ from: "a", to: "b" }];
  const base = layoutKey(ns, es);
  assert.equal(layoutKey([{ ...ns[1], status: "down" }, ns[0]], es), base);
  assert.notEqual(layoutKey([{ ...ns[0], x: 1, y: 2 }, ns[1]], es), base);
  assert.notEqual(layoutKey([{ ...ns[0], site: "branch" }, ns[1]], es), base);
  assert.notEqual(layoutKey(ns, []), base);
});
