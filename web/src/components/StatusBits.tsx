// SPDX-License-Identifier: AGPL-3.0-only
// Building blocks shared by the customer portal, the public status pages and their preview.
import { useTranslation } from "react-i18next";
import type { ObjectState } from "../api";
import { safeLocale } from "../locale";

const BADGE: Record<ObjectState, string> = {
  operational: "badge-up",
  degraded: "badge-warn",
  partial_outage: "badge-down",
  major_outage: "badge-down",
  maintenance: "badge-info",
  unknown: "badge-off",
};

export function StateBadge({ state }: { state: ObjectState }) {
  const { t } = useTranslation();
  return <span className={`badge ${BADGE[state] ?? "badge-off"}`}>{t(`objectState.${state}`)}</span>;
}

/** Colour class of one day of availability (nothing measured = empty). */
function dayClass(v: number | null): string {
  if (v === null) return "uptime-day";
  if (v >= 99.9) return "uptime-day uptime-ok";
  if (v >= 99) return "uptime-day uptime-warn";
  return "uptime-day uptime-bad";
}

export function formatPercent(lang: string | undefined, v: number | null | undefined): string {
  if (v === null || v === undefined) return "–";
  return new Intl.NumberFormat(safeLocale(lang), { maximumFractionDigits: v >= 99.99 && v < 100 ? 3 : 2 }).format(v) + " %";
}

/** One bar per day, oldest first. */
export function UptimeBars({ days }: { days: { date: string; availability: number | null }[] }) {
  const { t, i18n } = useTranslation();
  if (days.length === 0) return null;
  const lang = i18n.resolvedLanguage;
  return (
    <div className="uptime-bars" role="img" aria-label={t("statusPage.historyLabel", { count: days.length })}>
      {days.map((d) => (
        <span
          key={d.date}
          className={dayClass(d.availability)}
          title={`${new Intl.DateTimeFormat(safeLocale(lang), { dateStyle: "medium" }).format(new Date(d.date + "T12:00:00"))}: ${
            d.availability === null ? t("statusPage.noData") : formatPercent(lang, d.availability)
          }`}
        />
      ))}
    </div>
  );
}
