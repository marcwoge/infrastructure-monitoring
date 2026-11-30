// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, UNAUTHENTICATED_EVENT, type User, type VersionInfo } from "./api";
import { useBranding } from "./branding";
import { Header } from "./components/Header";
import { TwoFactorPanel } from "./components/TwoFactor";
import { lazyPage, PageBoundary } from "./lazy";
import { AuthLayout, ChangePasswordForm, LoginPage } from "./pages/Login";
import { splitRoute, useRoute } from "./router";
import { usePoll } from "./usePoll";

// Pages are loaded on first use; login, header and account forms stay in the initial bundle.
const AlertsPage = lazyPage(() => import("./pages/Alerts"), "AlertsPage");
const ChecksPage = lazyPage(() => import("./pages/Checks"), "ChecksPage");
const ServicesPage = lazyPage(() => import("./pages/Services"), "ServicesPage");
const DashboardsIndex = lazyPage(() => import("./pages/Dashboards"), "DashboardsIndex");
const DashboardPage = lazyPage(() => import("./pages/Dashboards"), "DashboardPage");
const CustomDashboardPage = lazyPage(() => import("./pages/Dashboards"), "CustomDashboardPage");
const DashboardEditor = lazyPage(() => import("./pages/DashboardEditor"), "DashboardEditor");
const Dashboard = lazyPage(() => import("./pages/Dashboard"), "Dashboard");
const HostDetailPage = lazyPage(() => import("./pages/HostDetail"), "HostDetailPage");
const LogsPage = lazyPage(() => import("./pages/Logs"), "LogsPage");
const Settings = lazyPage(() => import("./pages/Settings"), "Settings");
const SecurityPage = lazyPage(() => import("./pages/Security"), "SecurityPage");
const SecurityScorePage = lazyPage(() => import("./pages/SecurityScore"), "SecurityScorePage");
const ReportsPage = lazyPage(() => import("./pages/Reports"), "ReportsPage");
const PortalPage = lazyPage(() => import("./pages/Portal"), "PortalPage");
const TopologyPage = lazyPage(() => import("./pages/Topology"), "TopologyPage");

export default function App() {
  const { t } = useTranslation();
  // undefined = still checking the session
  const [user, setUser] = useState<User | null | undefined>(undefined);

  useEffect(() => {
    api.me().then(setUser, () => setUser(null));
    const onLogout = () => setUser(null);
    window.addEventListener(UNAUTHENTICATED_EVENT, onLogout);
    return () => window.removeEventListener(UNAUTHENTICATED_EVENT, onLogout);
  }, []);

  if (user === undefined) return null;
  if (user === null) return <LoginPage onLogin={setUser} />;
  if (user.mustChangePassword) {
    return (
      <AuthLayout>
        <ChangePasswordForm forced onDone={setUser} />
      </AuthLayout>
    );
  }
  if (user.mfaSetupRequired) {
    return (
      <AuthLayout>
        <h1 className="auth-title">{t("mfa.title")}</h1>
        <TwoFactorPanel forced onChange={setUser} />
        <button type="button" className="btn btn-link" onClick={() => void api.logout().finally(() => setUser(null))}>
          {t("auth.logout")}
        </button>
      </AuthLayout>
    );
  }
  return <Shell user={user} setUser={setUser} />;
}

function Shell({ user, setUser }: { user: User; setUser: (u: User | null) => void }) {
  const { t } = useTranslation();
  const b = useBranding();
  const route = useRoute();
  const version = usePoll(api.version, 5 * 60_000);

  const { path, params } = splitRoute(route);
  const dashMatch = /^\/dashboards\/([a-z0-9-]+)\/([A-Za-z0-9_]+)$/.exec(path);
  // own dashboards: "/dashboards/u/<id>" ("u" is no valid package id), "/dashboards/u/<id>/edit", "/dashboards/new"
  const ownMatch = /^\/dashboards\/u\/(\d+)(\/edit)?$/.exec(path);
  const hostMatch = /^\/hosts\/(\d+)(?:\/(logs|web))?$/.exec(path);

  const customer = user.role === "customer";
  let page;
  // customers: the portal, their reports and their account; the server enforces the same for the API
  if (customer && path === "/reports") page = <ReportsPage linkHosts={false} />;
  else if (customer && route !== "/account") page = <PortalPage />;
  else if (path === "/portal") page = <PortalPage />;
  else if (route.startsWith("/settings") && user.role === "admin") page = <Settings route={route} />;
  else if (hostMatch) page = <HostDetailPage key={hostMatch[1]} id={Number(hostMatch[1])} tab={hostMatch[2] ?? "overview"} isAdmin={user.role === "admin"} canIgnore={user.role === "admin" || user.role === "operator"} />;
  // keyed by the route: following another log link starts a fresh search
  else if (path === "/logs") page = <LogsPage key={route} params={params} canCreateRule={user.role === "admin"} />;
  else if (path === "/checks") page = <ChecksPage user={user} />;
  else if (path === "/services") page = <ServicesPage user={user} />;
  else if (path === "/topology") page = <TopologyPage user={user} />;
  else if (path === "/reports") page = <ReportsPage />;
  else if (path === "/security") page = <SecurityPage />;
  else if (path === "/security/score") page = <SecurityScorePage />;
  else if (path === "/dashboards") page = <DashboardsIndex />;
  else if (path === "/dashboards/new" && user.role !== "viewer") page = <DashboardEditor key={path} />;
  else if (ownMatch?.[2] && user.role !== "viewer") page = <DashboardEditor key={path} id={Number(ownMatch[1])} />;
  else if (ownMatch) page = <CustomDashboardPage key={path} id={Number(ownMatch[1])} />;
  else if (dashMatch) page = <DashboardPage key={path} ext={dashMatch[1]} dash={dashMatch[2]} />;
  else if (route === "/account")
    page = (
      <div className="settings-body">
        {user.source === "oidc" ? (
          <section className="card narrow">
            <h2>{t("auth.account")}</h2>
            <p className="muted">{t("sso.accountNote")}</p>
          </section>
        ) : (
          <>
            {user.source === "ldap" ? (
              <section className="card narrow">
                <h2>{t("auth.account")}</h2>
                <p className="muted">{t("ldap.accountNote")}</p>
              </section>
            ) : (
              <section className="card narrow">
                <h2>{t("auth.changePassword")}</h2>
                <ChangePasswordForm onDone={setUser} />
              </section>
            )}
            <section className="card narrow">
              <h2>{t("mfa.title")}</h2>
              <TwoFactorPanel onChange={setUser} />
            </section>
          </>
        )}
      </div>
    );
  else if (route === "/alerts" || route === "/alerts/maintenance")
    page = <AlertsPage key={route} user={user} initialTab={route === "/alerts/maintenance" ? "maintenance" : "open"} />;
  else page = <Dashboard user={user} />;

  return (
    <div className="layout">
      <Header user={user} route={route} onLogout={() => void api.logout().finally(() => setUser(null))} />
      <main className="main">
        {/* keyed by the section: after a load error, opening another section tries again */}
        <PageBoundary key={path.split("/")[1]}>{page}</PageBoundary>
      </main>
      <footer className="footer muted small">
        <span title={buildInfo(version.data)}>
          {t("app.footer", { product: b.productName, version: version.data?.version ?? "" })}
        </span>
        {b.imprintUrl && (
          <>
            {" · "}
            <a href={b.imprintUrl}>{t("app.imprint")}</a>
          </>
        )}
        {b.privacyUrl && (
          <>
            {" · "}
            <a href={b.privacyUrl}>{t("app.privacy")}</a>
          </>
        )}
        {b.supportUrl && (
          <>
            {" · "}
            <a href={b.supportUrl}>{t("app.support")}</a>
          </>
        )}
      </footer>
    </div>
  );
}

// tooltip on the version in the footer: commit and build date of a release build
function buildInfo(v: VersionInfo | undefined): string | undefined {
  if (!v) return undefined;
  const parts = [];
  if (v.commit && v.commit !== "unknown") parts.push(v.commit.slice(0, 12));
  if (v.date && v.date !== "unknown") parts.push(v.date.slice(0, 10));
  return parts.length ? parts.join(" · ") : undefined;
}
