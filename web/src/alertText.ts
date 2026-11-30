// SPDX-License-Identifier: AGPL-3.0-only
import type { TFunction } from "i18next";
import type { Alert } from "./api";
import i18next from "i18next";
import { extensionRuleName } from "./extViews";

/** Baseline rules and the unit of their measured value (mirrors alerting.baselineRules in the backend). */
const BASELINE_UNITS: Record<string, "%" | "bit/s" | "s"> = {
  cpu_unusual: "%",
  memory_unusual: "%",
  disk_io_unusual: "%",
  network_unusual: "bit/s",
  check_latency_unusual: "s",
};

/** Unit of a rule threshold (mirrors alerting.Unit in the backend); "x" = a factor over the usual value. */
export function ruleUnit(kind: string): string {
  if (kind.startsWith("ext.") || kind.startsWith("log.")) return "";
  if (kind in BASELINE_UNITS) return "x";
  if (kind === "host_down") return "min";
  if (kind === "cert_expiry" || kind === "software_eol" || kind === "hyperv_checkpoint") return "d";
  if (kind === "security_event") return "level";
  if (kind === "disk_temperature") return "°C";
  if (kind === "ad_replication") return "count";
  if (["platform_component", "device_down", "check_failed", "database_down", "container_down", "service_down", "vuln_exploited", "image_vuln", "firmware_vuln", "network_vuln", "redis_persistence", "proxy_backend_down", "proxy_server_down", "disk_smart", "disk_sectors", "raid_degraded", "raid_rebuild", "ad_sysvol", "dhcp_failover", "hyperv_replication", "vm_heartbeat", "role_query_failed", "unknown_device"].includes(kind))
    return "";
  return "%";
}

function formatMeasure(unit: "%" | "bit/s" | "s", v: number): string {
  if (unit === "%") return `${Math.round(v)} %`;
  if (unit === "s") return v < 1 ? `${Math.round(v * 1000)} ms` : `${v.toFixed(1)} s`;
  for (const [div, name] of [[1e9, "Gbit/s"], [1e6, "Mbit/s"], [1e3, "kbit/s"]] as const) if (v >= div) return `${(v / div).toFixed(1)} ${name}`;
  return `${Math.round(v)} bit/s`;
}

export function formatAlertValue(kind: string, v: number | null | undefined, t?: TFunction): string {
  if (v === null || v === undefined) return "–";
  if (kind in BASELINE_UNITS) return formatMeasure(BASELINE_UNITS[kind], v);
  const unit = ruleUnit(kind);
  if (unit === "d") return t ? t("units.days", { count: Math.round(v) }) : `${Math.round(v)} d`;
  if (unit === "%") return `${Math.round(v)} %`;
  if (unit === "min") return `${Math.round(v)} min`;
  if (unit === "°C") return `${Math.round(v)} °C`;
  if (unit === "count") return String(Math.round(v));
  return String(v);
}

/** Human-readable description, e.g. "srv-a: disk C: 95 % full". */
export function describeAlert(t: TFunction, a: Alert): string {
  if (a.ruleKind.startsWith("ext.")) {
    const name = extensionRuleName(a.ruleKind, i18next.resolvedLanguage) ?? a.ruleKind;
    return [a.host, name + (a.subject ? ` ${a.subject}` : "") + (a.value !== null ? ` (${formatAlertValue(a.ruleKind, a.value, t)})` : "")]
      .filter(Boolean)
      .join(": ");
  }
  if (a.ruleKind.startsWith("log.")) return t("alertKinds.log", { host: a.host || "–", subject: a.subject, count: a.value ?? 0 });
  const subject = a.ruleKind === "platform_component" ? t(`components.${a.subject}`, { defaultValue: a.subject }) : a.subject;
  // support that has already ended is reported with 0 days left
  const key = a.ruleKind === "software_eol" && a.value !== null && a.value <= 0 ? "software_eol_ended" : a.ruleKind;
  return t(`alertKinds.${key}`, {
    host: a.host,
    subject,
    value: formatAlertValue(a.ruleKind, a.value, t),
    baseline: formatAlertValue(a.ruleKind, a.baseline, t),
    defaultValue: `${a.ruleKind} ${a.host} ${a.subject}`,
  });
}
