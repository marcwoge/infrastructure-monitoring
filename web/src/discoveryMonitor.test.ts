// SPDX-License-Identifier: AGPL-3.0-only
// Run with `npm test` (node --test; Node strips the types).
import assert from "node:assert/strict";
import { test } from "node:test";
import type { DiscoveredDevice } from "./api.ts";
import { monitorHref } from "./discoveryMonitor.ts";

const dev = (d: Partial<DiscoveredDevice>): DiscoveredDevice => ({
  id: 1,
  site: 1,
  tenant: "acme",
  collector: "collector-hq",
  ident: "02:00:00:00:00:01",
  ip: "192.0.2.10",
  mac: "",
  randomMac: false,
  vendor: "",
  hostname: "",
  ports: [],
  snmpName: "",
  snmpDescr: "",
  snmpObjectId: "",
  firstSeen: "",
  lastSeen: "",
  status: "new",
  statusBy: "",
  statusAt: null,
  inLastRun: true,
  type: "",
  packages: [],
  monitored: false,
  ...d,
});

const params = (href: string) => new URLSearchParams(href.slice(href.indexOf("?") + 1));

test("a matching package leads to its form", () => {
  const h = monitorHref(dev({ packages: [{ id: "proxmox-ve", port: 8006 }], ports: [22, 8006], hostname: "pve.example.org" }));
  assert.ok(h.startsWith("#/settings/extensions?"));
  assert.equal(params(h).get("url"), "https://pve.example.org:8006");
});

test("SNMP only when the device answered SNMP", () => {
  assert.ok(monitorHref(dev({ snmpObjectId: "1.3.6.1.4.1.9.1.1", ports: [22] })).startsWith("#/settings/devices?add=1&"));
  assert.ok(!monitorHref(dev({ ports: [80] })).includes("add=1&"));
});

test("servers get the agent", () => {
  assert.equal(monitorHref(dev({ ports: [22, 443] })), "#/settings/agents");
  assert.equal(monitorHref(dev({ ports: [3389] })), "#/settings/agents");
  assert.equal(monitorHref(dev({ type: "linux" })), "#/settings/agents");
});

test("other devices get a check", () => {
  let p = params(monitorHref(dev({ ports: [443], hostname: "web.example.org" })));
  assert.deepEqual([p.get("add"), p.get("type"), p.get("target")], ["check", "http", "https://web.example.org"]);
  p = params(monitorHref(dev({ ports: [8080] })));
  assert.deepEqual([p.get("type"), p.get("target")], ["http", "http://192.0.2.10:8080"]);
  p = params(monitorHref(dev({ ports: [9100] })));
  assert.deepEqual([p.get("type"), p.get("target")], ["tcp", "192.0.2.10:9100"]);
  p = params(monitorHref(dev({})));
  assert.deepEqual([p.get("type"), p.get("target"), p.get("collector"), p.get("tenant")], ["icmp", "192.0.2.10", "collector-hq", "acme"]);
});
