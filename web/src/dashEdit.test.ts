// SPDX-License-Identifier: AGPL-3.0-only
// Run with `npm test` (node --test; Node strips the types).
import assert from "node:assert/strict";
import { test } from "node:test";
import { changeMetric, changeType, forSave, keepHosts, movePanel, newPanel, panelProblem, setText, toAdvanced, toGuided, type PanelDef } from "./dashEdit.ts";

const metrics = [
  { id: "cpu", name: { en: "CPU usage", de: "CPU-Auslastung" }, unit: "%" },
  { id: "memory", name: { en: "Memory usage", de: "Speicherauslastung" }, unit: "%" },
];

test("setText keeps other languages and fills the English fallback", () => {
  assert.deepEqual(setText(undefined, "de", "Last"), { de: "Last", en: "Last" });
  assert.deepEqual(setText({ en: "Load", de: "Last" }, "de", "Auslastung"), { en: "Load", de: "Auslastung" });
  assert.deepEqual(setText({ en: "Load", de: "Last" }, "de", ""), { en: "Load" });
});

test("the English fallback follows text typed character by character", () => {
  let t: Record<string, string> = {};
  for (const prefix of ["A", "Au", "Aus", "Auslastung"]) t = setText(t, "de", prefix);
  assert.deepEqual(t, { de: "Auslastung", en: "Auslastung" });
  // an English text of its own is kept
  t = setText(t, "en", "Usage");
  for (const prefix of ["L", "La", "Last"]) t = setText(t, "de", prefix);
  assert.deepEqual(t, { de: "Last", en: "Usage" });
});

test("a title typed in German survives a metric change", () => {
  let p: PanelDef = { title: { en: "CPU usage", de: "CPU-Auslastung" }, type: "chart", guided: { metric: "cpu" } };
  p = { ...p, title: {} };
  for (const prefix of ["W", "We", "Web-CPU"]) p = { ...p, title: setText(p.title, "de", prefix) };
  assert.deepEqual(changeMetric(p, "memory", metrics).title, { de: "Web-CPU", en: "Web-CPU" });
  // edited only in one language: still the user's title
  const half: PanelDef = { ...p, title: { en: "CPU usage", de: "CPU Web" } };
  assert.deepEqual(changeMetric(half, "memory", metrics).title, half.title);
});

test("keepHosts drops systems that can no longer be picked", () => {
  const panels: PanelDef[] = [
    { title: {}, type: "chart", guided: { metric: "cpu", hosts: ["a", "b"] } },
    { title: {}, type: "stat", guided: { metric: "cpu", hosts: ["a"] } },
    { title: {}, type: "stat", query: "up" },
  ];
  const kept = keepHosts(panels, ["a"]);
  assert.deepEqual(kept[0].guided?.hosts, ["a"]);
  assert.equal(kept[1], panels[1]);
  assert.equal(kept[2], panels[2]);
  assert.deepEqual(keepHosts(panels, [])[0].guided?.hosts, []);
});

test("guided panels are saved with their choices only", () => {
  const p: PanelDef = { ...newPanel("chart", "cpu"), query: "x", series: [{ query: "derived" }] };
  p.guided = { metric: "cpu", hosts: [], agg: "" };
  assert.deepEqual(forSave(p), { title: {}, type: "chart", width: 2, guided: { metric: "cpu" } });
  p.guided = { metric: "cpu", hosts: ["web1"], agg: "max" };
  assert.deepEqual(forSave(p).guided, { metric: "cpu", hosts: ["web1"], agg: "max" });
});

test("advanced panels drop empty parts", () => {
  const chart: PanelDef = { title: { en: "T" }, type: "chart", width: 3, unit: " ", series: [{ query: " up " }, { query: "" }] };
  assert.deepEqual(forSave(chart), { title: { en: "T" }, type: "chart", width: 1, series: [{ query: "up" }] });
  const table = toAdvanced({ ...newPanel("table"), query: "up" });
  assert.equal(forSave(table).columns?.length, 2);
});

test("switching modes and types keeps the queries", () => {
  const guided: PanelDef = { title: { en: "CPU usage" }, type: "stat", width: 1, query: "avg(cpu)", guided: { metric: "cpu" } };
  const adv = toAdvanced(guided);
  assert.equal(adv.guided, undefined);
  assert.equal(adv.query, "avg(cpu)");
  const chart = changeType(adv, "chart");
  assert.deepEqual(chart.series, [{ query: "avg(cpu)" }]);
  assert.equal(changeType(chart, "table").query, "avg(cpu)");
  assert.deepEqual(toGuided(chart, "memory").guided, { metric: "memory" });
  assert.equal(changeType(guided, "table").guided?.metric, "cpu");
});

test("a title set from the metric follows the metric, an own title stays", () => {
  const auto: PanelDef = { title: { en: "CPU usage", de: "CPU-Auslastung" }, type: "chart", guided: { metric: "cpu" } };
  assert.deepEqual(changeMetric(auto, "memory", metrics).title, {});
  const own: PanelDef = { ...auto, title: { en: "Web CPU" } };
  assert.deepEqual(changeMetric(own, "memory", metrics).title, { en: "Web CPU" });
  assert.equal(changeMetric(own, "memory", metrics).guided?.metric, "memory");
});

test("problems are found before saving", () => {
  assert.equal(panelProblem(newPanel("chart")), "series");
  assert.equal(panelProblem(newPanel("stat")), "query");
  assert.equal(panelProblem({ ...newPanel("table"), query: "up", columns: [] }), "columns");
  assert.equal(panelProblem(newPanel("stat", "cpu")), undefined);
  assert.equal(panelProblem({ title: {}, type: "chart", guided: { metric: "" } }), "metric");
});

test("movePanel swaps neighbours and ignores moves past the ends", () => {
  assert.deepEqual(movePanel([1, 2, 3], 0, 1), [2, 1, 3]);
  assert.deepEqual(movePanel([1, 2, 3], 0, -1), [1, 2, 3]);
  assert.deepEqual(movePanel([1, 2, 3], 2, 1), [1, 2, 3]);
});
