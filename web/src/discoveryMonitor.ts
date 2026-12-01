// SPDX-License-Identifier: AGPL-3.0-only
import type { DiscoveredDevice } from "./api";

/** A valid object name (A-Z a-z 0-9 . _ -, at most 63 characters) from a discovered device. */
export function discoveredName(d: Pick<DiscoveredDevice, "hostname" | "snmpName" | "ip">): string {
  const base = (d.hostname || d.snmpName || "").split(".")[0];
  const clean = base
    .replace(/[^A-Za-z0-9._-]+/g, "-")
    .replace(/^[^A-Za-z0-9]+/, "")
    .slice(0, 63);
  return clean || "dev-" + d.ip.replace(/[^A-Za-z0-9]+/g, "-").slice(0, 59);
}

/** Ports of a server that is best monitored by the Ironwatch agent (SSH, RDP, WinRM). */
const agentPorts = [22, 3389, 5985, 5986];
/** Device types that are monitored by the agent (installed on the system itself). */
const agentTypes = ["linux", "windows", "server", "hypervisor", "backup"];

/**
 * Where "Monitor" leads:
 * - the form of the best matching package (address and URL pre-filled);
 * - a device that answered SNMP: the SNMP device form;
 * - a server (agent ports or type): installing the agent;
 * - otherwise a check: web check for a web port, port check for another open port, else ping.
 */
export function monitorHref(d: DiscoveredDevice): string {
  const name = discoveredName(d);
  const host = d.hostname || d.ip;
  const pkg = d.packages[0];
  if (pkg) {
    const p = new URLSearchParams({
      add: pkg.id,
      name,
      tenant: d.tenant,
      collector: d.collector,
      address: d.ip,
      url: "https://" + host + (pkg.port ? ":" + pkg.port : ""),
    });
    return "#/settings/extensions?" + p.toString();
  }
  if (d.snmpObjectId || d.snmpDescr || d.snmpName) {
    return "#/settings/devices?" + new URLSearchParams({ add: "1", name, address: d.ip, collector: d.collector, tenant: d.tenant }).toString();
  }
  if (agentTypes.includes(d.type) || d.ports.some((p) => agentPorts.includes(p))) {
    return "#/settings/agents";
  }
  const check = (type: string, target: string) =>
    "#/settings/devices?" + new URLSearchParams({ add: "check", name, type, target, collector: d.collector, tenant: d.tenant }).toString();
  const https = [443, 8443].find((p) => d.ports.includes(p));
  if (https) return check("http", "https://" + host + (https === 443 ? "" : ":" + https));
  const http = [80, 8080].find((p) => d.ports.includes(p));
  if (http) return check("http", "http://" + host + (http === 80 ? "" : ":" + http));
  if (d.ports.length > 0) return check("tcp", d.ip + ":" + d.ports[0]);
  return check("icmp", d.ip);
}

