// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, type User } from "../api";
import { url } from "../base";
import { useBranding } from "../branding";
import { LANGUAGES } from "../i18n";

type Theme = "light" | "dark";

function initialTheme(): Theme {
  try {
    const stored = localStorage.getItem("ironwatch.theme");
    if (stored === "light" || stored === "dark") return stored;
  } catch {
    /* storage unavailable */
  }
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

export function Header({ user, route, onLogout }: { user: User; route: string; onLogout: () => void }) {
  const { t, i18n } = useTranslation();
  const b = useBranding();
  const [theme, setTheme] = useState<Theme>(initialTheme);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      localStorage.setItem("ironwatch.theme", theme);
    } catch {
      /* storage unavailable */
    }
  }, [theme]);

  useEffect(() => {
    document.documentElement.lang = i18n.resolvedLanguage ?? b.defaultLocale;
  }, [i18n.resolvedLanguage, b.defaultLocale]);

  const [security, setSecurity] = useState(false);
  const customer = user.role === "customer";
  useEffect(() => {
    if (customer) return; // not part of the customer portal
    api
      .status()
      .then((s) => setSecurity(s.components.some((c) => c.id === "wazuh" && c.state !== "disabled")))
      .catch(() => setSecurity(false));
    // container image scanning (Trivy on the agents) also works without the security module
    api
      .images()
      .then((r) => r.hosts.length > 0 && setSecurity(true))
      .catch(() => undefined);
    // so does the device firmware check (inventory of extension packages)
    api
      .firmware()
      .then((r) => r.items.length > 0 && setSecurity(true))
      .catch(() => undefined);
    // so do the network scans of a Greenbone installation
    api
      .networkVulns({ severity: "critical", limit: "1" })
      .then((r) => (r.connections.length > 0 || r.total > 0) && setSecurity(true))
      .catch(() => undefined);
  }, [customer]);
  const logo = url(theme === "dark" && b.logoDarkUrl ? b.logoDarkUrl : b.logoUrl);
  const nav = customer
    ? [
        { href: "#/", label: t("nav.dashboard"), active: route !== "/reports" && route !== "/account" },
        { href: "#/reports", label: t("nav.reports"), active: route === "/reports" },
      ]
    : [
        { href: "#/", label: t("nav.dashboard"), active: route === "/" || route.startsWith("/hosts/") },
        { href: "#/alerts", label: t("nav.alerts"), active: route.startsWith("/alerts") },
        { href: "#/logs", label: t("nav.logs"), active: route.startsWith("/logs") },
        { href: "#/checks", label: t("nav.checks"), active: route === "/checks" },
        { href: "#/services", label: t("nav.services"), active: route === "/services" },
        { href: "#/topology", label: t("nav.topology"), active: route === "/topology" },
        { href: "#/reports", label: t("nav.reports"), active: route === "/reports" },
        ...(security ? [{ href: "#/security", label: t("nav.security"), active: route.startsWith("/security") }] : []),
        // own dashboards for everyone, plus those of extension packages
        { href: "#/dashboards", label: t("nav.dashboards"), active: route.startsWith("/dashboards") },
        ...(user.role === "admin" ? [{ href: "#/settings/users", label: t("nav.settings"), active: route.startsWith("/settings") }] : []),
      ];

  return (
    <header className="header">
      <a className="brand" href="#/">
        <img src={logo} alt="" className="brand-logo" />
        <div>
          <div className="brand-name">{b.productName}</div>
          <div className="brand-sub">{t("app.subtitle")}</div>
        </div>
      </a>
      <nav className="nav" aria-label={t("nav.main")}>
        {nav.map((n) => (
          <a key={n.href} href={n.href} className={n.active ? "nav-link active" : "nav-link"} aria-current={n.active ? "page" : undefined}>
            {n.label}
          </a>
        ))}
      </nav>
      <div className="header-actions">
        <label className="visually-hidden" htmlFor="lang">
          {t("app.language")}
        </label>
        <select id="lang" value={i18n.resolvedLanguage} onChange={(e) => void i18n.changeLanguage(e.target.value)}>
          {LANGUAGES.map((l) => (
            <option key={l.code} value={l.code}>
              {l.label}
            </option>
          ))}
        </select>
        <button type="button" className="btn" title={t("app.theme.toggle")} onClick={() => setTheme(theme === "dark" ? "light" : "dark")}>
          {theme === "dark" ? t("app.theme.light") : t("app.theme.dark")}
        </button>
        <details className="user-menu">
          <summary className="btn">{user.displayName || user.username}</summary>
          <div className="user-menu-panel">
            <div className="muted small">
              {user.username} · {t(`roles.${user.role}`)}
            </div>
            <a href="#/account" className="menu-item">
              {t("auth.account")}
            </a>
            <button type="button" className="menu-item" onClick={onLogout}>
              {t("auth.logout")}
            </button>
          </div>
        </details>
      </div>
    </header>
  );
}
