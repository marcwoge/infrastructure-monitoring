// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, type AuditEntry } from "../../api";
import { ErrorBanner, useAction } from "../../ui";

export function AuditSettings() {
  const { t, i18n } = useTranslation();
  const [entries, setEntries] = useState<AuditEntry[]>([]);
  const load = useAction();

  useEffect(() => {
    void load.run(async () => setEntries((await api.audit()).entries));
  }, []);

  const fmt = new Intl.DateTimeFormat(i18n.resolvedLanguage, { dateStyle: "short", timeStyle: "medium" });

  return (
    <section className="card">
      <h2>{t("settings.audit.title")}</h2>
      <p className="muted small">{t("settings.audit.intro")}</p>
      <ErrorBanner text={load.error} />
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>{t("settings.audit.time")}</th>
              <th>{t("settings.audit.actor")}</th>
              <th>{t("settings.audit.action")}</th>
              <th>{t("settings.audit.target")}</th>
              <th>{t("settings.audit.ip")}</th>
            </tr>
          </thead>
          <tbody>
            {entries.map((e) => (
              <tr key={e.id}>
                <td className="num">{fmt.format(new Date(e.at))}</td>
                <td>{e.actor || "–"}</td>
                <td>{t(`audit.${e.action.replace(".", "_")}`, { defaultValue: e.action })}</td>
                <td>{e.target || "–"}</td>
                <td className="num">{e.ip || "–"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
