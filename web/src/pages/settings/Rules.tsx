// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, type Rule, type Severity } from "../../api";
import { extensionRuleName, useExtensionViews } from "../../extViews";
import { ErrorBanner, useAction } from "../../ui";
import { LogRulesCard } from "./LogRules";

const SEVERITIES: Severity[] = ["info", "warning", "critical"];
const ORDER = ["host_down", "cpu_high", "memory_high", "disk_full", "disk_critical", "cpu_unusual", "memory_unusual", "disk_io_unusual", "network_unusual", "database_down", "redis_memory", "redis_persistence", "container_down", "service_down", "web_errors", "proxy_backend_down", "proxy_server_down", "disk_smart", "disk_sectors", "disk_wear", "disk_temperature", "raid_degraded", "raid_rebuild", "ad_replication", "ad_sysvol", "dhcp_scope_full", "dhcp_failover", "hyperv_replication", "vm_heartbeat", "hyperv_checkpoint", "role_query_failed", "security_event", "vuln_exploited", "image_vuln", "network_vuln", "software_eol", "device_down", "check_failed", "check_latency_unusual", "cert_expiry", "unknown_device", "platform_component", "extension_update"];

export function RulesSettings() {
  const { t, i18n } = useTranslation();
  useExtensionViews(); // names of extension rules
  const [rules, setRules] = useState<Rule[]>([]);
  const [savedKind, setSavedKind] = useState<string>();
  const load = useAction();
  const save = useAction();

  useEffect(() => {
    void load.run(async () => {
      const r = await api.rules();
      setRules([...r.rules].sort((a, b) => ORDER.indexOf(a.kind) - ORDER.indexOf(b.kind)));
    });
  }, []);

  const update = (kind: string, patch: Partial<Rule>) => {
    setSavedKind(undefined);
    setRules((rs) => rs.map((r) => (r.kind === kind ? { ...r, ...patch } : r)));
  };

  const persist = async (r: Rule) => {
    if (await save.run(() => api.updateRule(r))) setSavedKind(r.kind);
  };

  return (
    <>
    <section className="card">
      <h2>{t("settings.rules.title")}</h2>
      <p className="muted small">{t("settings.rules.intro")}</p>
      <ErrorBanner text={load.error ?? save.error} />
      <div className="table-wrap">
        <table className="rules">
          <thead>
            <tr>
              <th>{t("settings.rules.active")}</th>
              <th>{t("settings.rules.rule")}</th>
              <th>{t("settings.rules.threshold")}</th>
              <th>{t("settings.rules.for")}</th>
              <th>{t("alerts.severity")}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {rules.map((r) => (
              <tr key={r.kind}>
                <td>
                  <input type="checkbox" checked={r.enabled} aria-label={t("settings.rules.active")} onChange={(e) => update(r.kind, { enabled: e.target.checked })} />
                </td>
                <td className="wrap">
                  {r.kind.startsWith("ext.") ? (
                    <>
                      <div className="strong">{extensionRuleName(r.kind, i18n.resolvedLanguage) ?? r.kind}</div>
                      <div className="muted small">{t("settings.rules.fromExtension", { id: r.kind.split(".")[1] })}</div>
                    </>
                  ) : (
                    <>
                      <div className="strong">{t(`settings.rules.kinds.${r.kind}.name`)}</div>
                      <div className="muted small">{t(`settings.rules.kinds.${r.kind}.desc`)}</div>
                    </>
                  )}
                </td>
                <td>
                  {r.unit ? (
                    <div className="unit-input">
                      <input
                        type="number"
                        min={r.unit === "min" ? 2 : r.unit === "x" ? 1.2 : r.unit === "count" ? 0 : 1}
                        max={r.unit === "%" ? 99 : r.unit === "d" ? 365 : r.unit === "level" ? 16 : r.unit === "x" ? 20 : r.unit === "count" ? 100 : 1440}
                        step={r.unit === "x" ? 0.1 : undefined}
                        value={r.threshold}
                        onChange={(e) => update(r.kind, { threshold: Number(e.target.value) })}
                      />
                      <span className="muted small">{r.unit === "d" ? t("units.daysShort") : r.unit === "level" ? t("units.level") : r.unit === "x" ? t("units.factor") : r.unit === "count" ? t("units.failures") : r.unit}</span>
                    </div>
                  ) : (
                    "–"
                  )}
                </td>
                <td>
                  <div className="unit-input">
                    <input type="number" min={0} max={1440} value={Math.round(r.forSeconds / 60)} onChange={(e) => update(r.kind, { forSeconds: Number(e.target.value) * 60 })} />
                    <span className="muted small">min</span>
                  </div>
                </td>
                <td>
                  <select value={r.severity} onChange={(e) => update(r.kind, { severity: e.target.value as Severity })}>
                    {SEVERITIES.map((s) => (
                      <option key={s} value={s}>
                        {t(`severity.${s}`)}
                      </option>
                    ))}
                  </select>
                </td>
                <td className="actions">
                  {savedKind === r.kind ? (
                    <span className="small ok-text">{t("common.saved")}</span>
                  ) : (
                    <button type="button" className="btn btn-small" disabled={save.busy} onClick={() => void persist(r)}>
                      {t("common.save")}
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
    <LogRulesCard />
    </>
  );
}
