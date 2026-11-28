// SPDX-License-Identifier: AGPL-3.0-only
import { useTranslation } from "react-i18next";
import type { ComponentStatus } from "../api";

export function ComponentsPanel({ components }: { components: ComponentStatus[] }) {
  const { t } = useTranslation();
  return (
    <section className="card">
      <h2>{t("components.title")}</h2>
      <ul className="component-list">
        {components.map((c) => (
          <li key={c.id} className="component">
            <span className={`dot dot-${c.state}`} aria-hidden="true" />
            <div className="component-main">
              <div className="component-name">{t(`components.${c.id}`, { defaultValue: c.id })}</div>
              <div className="muted small">
                {t(`components.state.${c.state}`)}
                {c.state === "up" && <> · {t("components.latency", { ms: c.latencyMs })}</>}
                {c.id === "wazuh" && c.details?.agents_total !== undefined && (
                  <>
                    {" · "}
                    {t("components.agents", {
                      active: c.details.agents_active ?? 0,
                      total: c.details.agents_total,
                    })}
                  </>
                )}
              </div>
              {c.error && <div className="error small">{c.error}</div>}
            </div>
          </li>
        ))}
      </ul>
    </section>
  );
}
