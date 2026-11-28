// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

import { useCallback, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, type SystemRef } from "../api";
import { useErrorText } from "../ui";
import { usePoll } from "../usePoll";

/**
 * What a system depends on (a Proxmox node, ESXi host, site collector or a system chosen by an administrator) and
 * which systems depend on it. While the parent is down, alerts of the dependent systems are follow-on faults.
 */
export function DependencyLine({ hostId, tenant, isAdmin }: { hostId: number; tenant: string; isAdmin?: boolean }) {
  const { t } = useTranslation();
  const errorText = useErrorText();
  const load = useCallback(() => api.hostDependency(hostId), [hostId]);
  const dep = usePoll(load, 60_000);
  const [editing, setEditing] = useState(false);
  const [choice, setChoice] = useState("");
  const [hosts, setHosts] = useState<{ tenant: string; host: string }[]>([]);
  const [error, setError] = useState<string>();

  const d = dep.data;
  if (!d) return null;
  const link = (s: SystemRef) => (s.id ? <a href={`#/hosts/${s.id}`}>{s.host}</a> : <span>{s.host}</span>);
  const source = (s: SystemRef) => (s.source ? t(`dependency.source.${s.source}`) : "");

  const startEdit = async () => {
    setError(undefined);
    try {
      const list = await api.hosts();
      setHosts(list.hosts.filter((x) => x.id !== hostId).map((x) => ({ tenant: x.tenant, host: x.host })));
      setChoice(d.parent?.source === "manual" ? `${d.parent.tenant}/${d.parent.host}` : "");
      setEditing(true);
    } catch (e) {
      setError(errorText(e));
    }
  };
  const save = async () => {
    const [pt, ...rest] = choice ? choice.split("/") : ["", ""];
    try {
      await api.setHostParent(hostId, { tenant: pt, host: rest.join("/") });
      setEditing(false);
      dep.refresh();
    } catch (e) {
      setError(errorText(e));
    }
  };

  if (!d.parent && d.dependents.length === 0 && !isAdmin) return null;
  return (
    <div className="muted small dependency">
      {editing ? (
        <span className="row">
          {t("dependency.dependsOn")}{" "}
          <select value={choice} onChange={(e) => setChoice(e.target.value)}>
            <option value="">{t("dependency.automatic")}</option>
            {hosts.map((x) => (
              <option key={`${x.tenant}/${x.host}`} value={`${x.tenant}/${x.host}`}>
                {x.tenant === tenant ? x.host : `${x.host} (${x.tenant})`}
              </option>
            ))}
          </select>
          <button type="button" className="btn btn-small btn-primary" onClick={() => void save()}>
            {t("common.save")}
          </button>
          <button type="button" className="btn btn-small" onClick={() => setEditing(false)}>
            {t("common.cancel")}
          </button>
        </span>
      ) : (
        <>
          {d.parent ? (
            <span title={t("dependency.hint")}>
              {t("dependency.dependsOn")} {link(d.parent)} ({source(d.parent)})
            </span>
          ) : (
            isAdmin && <span title={t("dependency.hint")}>{t("dependency.none")}</span>
          )}
          {isAdmin && (
            <>
              {" "}
              <button type="button" className="link-btn" onClick={() => void startEdit()}>
                {t("dependency.change")}
              </button>
            </>
          )}
          {d.dependents.length > 0 && (
            <>
              {(d.parent || isAdmin) && " · "}
              {t("dependency.dependents", { count: d.dependents.length })}:{" "}
              {d.dependents.slice(0, 12).map((s, i) => (
                <span key={`${s.tenant}/${s.host}`}>
                  {i > 0 && ", "}
                  {link(s)}
                </span>
              ))}
              {d.dependents.length > 12 && ` … +${d.dependents.length - 12}`}
            </>
          )}
        </>
      )}
      {error && <span className="error"> {error}</span>}
    </div>
  );
}
