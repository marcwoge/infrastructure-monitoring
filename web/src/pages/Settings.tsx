// SPDX-License-Identifier: AGPL-3.0-only
import { useTranslation } from "react-i18next";
import { lazyPage, PageBoundary } from "../lazy";

// each section is loaded when it is opened
const AgentsSettings = lazyPage(() => import("./settings/Agents"), "AgentsSettings");
const AuditSettings = lazyPage(() => import("./settings/Audit"), "AuditSettings");
const BrandingSettingsPage = lazyPage(() => import("./settings/Branding"), "BrandingSettingsPage");
const DevicesSettings = lazyPage(() => import("./settings/Devices"), "DevicesSettings");
const ExtensionsSettings = lazyPage(() => import("./settings/Extensions"), "ExtensionsSettings");
const IntegrationsSettings = lazyPage(() => import("./settings/Integrations"), "IntegrationsSettings");
const LDAPSettings = lazyPage(() => import("./settings/LDAP"), "LDAPSettings");
const LogProcessingSettings = lazyPage(() => import("./settings/LogProcessing"), "LogProcessingSettings");
const GreenboneSettings = lazyPage(() => import("./settings/Greenbone"), "GreenboneSettings");
const NetworkDiscoverySettings = lazyPage(() => import("./settings/NetworkDiscovery"), "NetworkDiscoverySettings");
const NotificationsSettings = lazyPage(() => import("./settings/Notifications"), "NotificationsSettings");
const ReportsSettings = lazyPage(() => import("./settings/Reports"), "ReportsSettings");
const RulesSettings = lazyPage(() => import("./settings/Rules"), "RulesSettings");
const StatusPagesSettings = lazyPage(() => import("./settings/StatusPages"), "StatusPagesSettings");
const SSOSettings = lazyPage(() => import("./settings/SSO"), "SSOSettings");
const TenantsSettings = lazyPage(() => import("./settings/Tenants"), "TenantsSettings");
const UsersSettings = lazyPage(() => import("./settings/Users"), "UsersSettings");
const WatchdogSettingsPage = lazyPage(() => import("./settings/Watchdog"), "WatchdogSettingsPage");

const SECTIONS = [
  { path: "/settings/users", key: "users", Page: UsersSettings },
  { path: "/settings/sso", key: "sso", Page: SSOSettings },
  { path: "/settings/ldap", key: "ldap", Page: LDAPSettings },
  { path: "/settings/tenants", key: "tenants", Page: TenantsSettings },
  { path: "/settings/agents", key: "agents", Page: AgentsSettings },
  { path: "/settings/devices", key: "devices", Page: DevicesSettings },
  { path: "/settings/extensions", key: "extensions", Page: ExtensionsSettings },
  { path: "/settings/discovery", key: "netDiscovery", Page: NetworkDiscoverySettings },
  { path: "/settings/greenbone", key: "greenbone", Page: GreenboneSettings },
  { path: "/settings/notifications", key: "notifications", Page: NotificationsSettings },
  { path: "/settings/rules", key: "rules", Page: RulesSettings },
  { path: "/settings/reports", key: "reports", Page: ReportsSettings },
  { path: "/settings/status-pages", key: "statusPages", Page: StatusPagesSettings },
  { path: "/settings/log-processing", key: "logProcessing", Page: LogProcessingSettings },
  { path: "/settings/watchdog", key: "watchdog", Page: WatchdogSettingsPage },
  { path: "/settings/branding", key: "branding", Page: BrandingSettingsPage },
  { path: "/settings/integrations", key: "integrations", Page: IntegrationsSettings },
  { path: "/settings/audit", key: "audit", Page: AuditSettings },
] as const;

export function Settings({ route }: { route: string }) {
  const { t } = useTranslation();
  const current = SECTIONS.find((s) => route.startsWith(s.path)) ?? SECTIONS[0];
  const Page = current.Page;
  return (
    <div className="settings">
      <nav className="settings-nav" aria-label={t("nav.settings")}>
        {SECTIONS.map((s) => (
          <a key={s.key} href={"#" + s.path} className={s === current ? "settings-link active" : "settings-link"}>
            {t(`settings.${s.key}.nav`, { defaultValue: t(`settings.${s.key}.title`) })}
          </a>
        ))}
      </nav>
      <div className="settings-body">
        <PageBoundary key={current.key}>
          <Page />
        </PageBoundary>
      </div>
    </div>
  );
}
