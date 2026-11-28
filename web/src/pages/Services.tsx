// SPDX-License-Identifier: AGPL-3.0-only
import { useTranslation } from "react-i18next";
import type { User } from "../api";
import { ServicesTable } from "../components/Services";

/** All services of all visible systems: what runs where, what failed. */
export function ServicesPage({ user }: { user: User }) {
  const { t } = useTranslation();
  return (
    <>
      <h1 className="page-title">{t("services.title")}</h1>
      <section className="card">
        <p className="muted small">{t("services.intro")}</p>
        <ServicesTable canIgnore={user.role === "admin" || user.role === "operator"} />
      </section>
    </>
  );
}
