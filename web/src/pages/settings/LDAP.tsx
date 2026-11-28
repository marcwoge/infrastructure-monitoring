// SPDX-License-Identifier: AGPL-3.0-only
// Sign-in with LDAP / Active Directory.
import { useEffect, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { api, type LDAPInput, type LDAPTest, type Tenant } from "../../api";
import { ErrorBanner, Field, useAction } from "../../ui";
import { GroupMappings } from "./SSO";

/** Typical filters and attributes; the admin picks one and adapts it. */
const PRESETS = {
  ad: {
    userFilter: "(&(objectClass=user)(|(sAMAccountName={username})(userPrincipalName={username})))",
    usernameAttr: "sAMAccountName",
    nameAttr: "displayName",
    groupAttr: "memberOf",
    groupFilter: "",
  },
  adNested: {
    userFilter: "(&(objectClass=user)(|(sAMAccountName={username})(userPrincipalName={username})))",
    usernameAttr: "sAMAccountName",
    nameAttr: "displayName",
    groupAttr: "",
    groupFilter: "(&(objectClass=group)(member:1.2.840.113556.1.4.1941:={dn}))",
  },
  openldap: {
    userFilter: "(&(objectClass=inetOrgPerson)(uid={username}))",
    usernameAttr: "uid",
    nameAttr: "displayName",
    groupAttr: "memberOf",
    groupFilter: "",
  },
} as const;

export function LDAPSettings() {
  const { t } = useTranslation();
  const [l, setL] = useState<LDAPInput>();
  const [passwordSet, setPasswordSet] = useState(false);
  const [tenants, setTenants] = useState<Tenant[]>([]);
  const [saved, setSaved] = useState(false);
  const [testUser, setTestUser] = useState("");
  const [testPassword, setTestPassword] = useState("");
  const [result, setResult] = useState<LDAPTest>();
  const load = useAction();
  const save = useAction();
  const probe = useAction();

  useEffect(() => {
    void load.run(async () => {
      const [s, ts] = await Promise.all([api.ldapSettings(), api.tenants()]);
      const { passwordSet: set, ...rest } = s;
      setL(rest);
      setPasswordSet(set);
      setTenants(ts.tenants);
    });
  }, []);

  if (!l) return <ErrorBanner text={load.error} />;

  const change = (p: Partial<LDAPInput>) => {
    setSaved(false);
    setL({ ...l, ...p });
  };
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const r = await save.run(() => api.saveLdapSettings(l));
    if (r) {
      const { passwordSet: set, ...rest } = r;
      setL(rest);
      setPasswordSet(set);
      setSaved(true);
    }
  };
  const runTest = () => {
    setResult(undefined);
    void probe.run(() => api.testLdap({ ...l, testUsername: testUser, testPassword })).then((r) => r && setResult(r));
  };
  const err = (f: string) => (save.field === f ? save.error : probe.field === f ? probe.error : undefined);
  const plain = l.url.startsWith("ldap://") && !l.startTls;

  return (
    <section className="card">
      <h2>{t("settings.ldap.title")}</h2>
      <p className="muted small">{t("settings.ldap.intro")}</p>
      <form className="form" onSubmit={submit}>
        <label className="check">
          <input type="checkbox" checked={l.enabled} onChange={(e) => change({ enabled: e.target.checked })} />
          {t("settings.ldap.enabled")}
        </label>

        <h3>{t("settings.ldap.connection")}</h3>
        <Field label={t("settings.ldap.url")} hint={t("settings.ldap.urlHint")} error={err("url")}>
          <input value={l.url} placeholder="ldaps://dc01.corp.example:636" onChange={(e) => change({ url: e.target.value })} />
        </Field>
        <label className="check">
          <input type="checkbox" checked={l.startTls} disabled={l.url.startsWith("ldaps://")} onChange={(e) => change({ startTls: e.target.checked })} />
          {t("settings.ldap.startTls")}
        </label>
        {err("startTls") && <ErrorBanner text={err("startTls")} />}
        {plain && l.url && <div className="banner-warn">{t("settings.ldap.plainWarning")}</div>}
        <Field label={t("settings.ldap.caCert")} hint={t("settings.ldap.caCertHint")} error={err("caCert")}>
          <textarea rows={3} value={l.caCert} placeholder="-----BEGIN CERTIFICATE-----" onChange={(e) => change({ caCert: e.target.value })} />
        </Field>
        <Field label={t("settings.ldap.bindDn")} hint={t("settings.ldap.bindDnHint")} error={err("bindDn")}>
          <input value={l.bindDn} autoComplete="off" placeholder="CN=svc-ironwatch,OU=Service,DC=corp,DC=example" onChange={(e) => change({ bindDn: e.target.value })} />
        </Field>
        <Field
          label={t("settings.ldap.bindPassword")}
          hint={passwordSet ? t("settings.ldap.passwordKept") : t("settings.ldap.bindPasswordHint")}
          error={err("bindPassword")}
        >
          <div className="secret-row">
            <input
              type="password"
              autoComplete="new-password"
              value={l.bindPassword ?? ""}
              placeholder={passwordSet ? "••••••••" : ""}
              onChange={(e) => change({ bindPassword: e.target.value || undefined })}
            />
            {passwordSet && (
              <button type="button" className="btn" onClick={() => change({ bindPassword: "" })}>
                {t("settings.sso.secretRemove")}
              </button>
            )}
          </div>
        </Field>
        {l.bindPassword === "" && <p className="muted small">{t("settings.sso.secretWillBeRemoved")}</p>}

        <h3>{t("settings.ldap.users")}</h3>
        <div className="row">
          <span className="muted small">{t("settings.ldap.preset")}</span>
          {(Object.keys(PRESETS) as (keyof typeof PRESETS)[]).map((k) => (
            <button key={k} type="button" className="btn btn-small" onClick={() => change(PRESETS[k])}>
              {t(`settings.ldap.presets.${k}`)}
            </button>
          ))}
        </div>
        <Field label={t("settings.ldap.baseDn")} hint={t("settings.ldap.baseDnHint")} error={err("baseDn")}>
          <input value={l.baseDn} placeholder="OU=Staff,DC=corp,DC=example" onChange={(e) => change({ baseDn: e.target.value })} />
        </Field>
        <Field label={t("settings.ldap.userFilter")} hint={t("settings.ldap.userFilterHint")} error={err("userFilter")}>
          <input value={l.userFilter} onChange={(e) => change({ userFilter: e.target.value })} />
        </Field>
        <div className="form form-inline">
          <Field label={t("settings.ldap.usernameAttr")}>
            <input value={l.usernameAttr} onChange={(e) => change({ usernameAttr: e.target.value })} />
          </Field>
          <Field label={t("settings.ldap.nameAttr")}>
            <input value={l.nameAttr} onChange={(e) => change({ nameAttr: e.target.value })} />
          </Field>
        </div>

        <h3>{t("settings.ldap.groups")}</h3>
        <Field label={t("settings.ldap.groupAttr")} hint={t("settings.ldap.groupAttrHint")}>
          <input value={l.groupAttr} onChange={(e) => change({ groupAttr: e.target.value })} />
        </Field>
        <Field label={t("settings.ldap.groupFilter")} hint={t("settings.ldap.groupFilterHint")} error={err("groupFilter")}>
          <input value={l.groupFilter} onChange={(e) => change({ groupFilter: e.target.value })} />
        </Field>
        {l.groupFilter && (
          <Field label={t("settings.ldap.groupBaseDn")} hint={t("settings.ldap.groupBaseDnHint")} error={err("groupBaseDn")}>
            <input value={l.groupBaseDn} onChange={(e) => change({ groupBaseDn: e.target.value })} />
          </Field>
        )}

        <h3>{t("settings.sso.mappings")}</h3>
        <p className="muted small">{t("settings.ldap.mappingsIntro")}</p>
        {err("mappings") && <ErrorBanner text={err("mappings")} />}
        <GroupMappings tenants={tenants} value={l.mappings} onChange={(mappings) => change({ mappings })} placeholder={t("settings.ldap.groupPlaceholder")} />

        <h3>{t("settings.ldap.test")}</h3>
        <p className="muted small">{t("settings.ldap.testIntro")}</p>
        <div className="form form-inline">
          <Field label={t("settings.ldap.testUser")}>
            <input value={testUser} autoComplete="off" onChange={(e) => setTestUser(e.target.value)} />
          </Field>
          <Field label={t("settings.ldap.testPassword")}>
            <input type="password" autoComplete="new-password" value={testPassword} onChange={(e) => setTestPassword(e.target.value)} />
          </Field>
          <button type="button" className="btn" disabled={probe.busy || !l.url} onClick={runTest}>
            {t("settings.ldap.testButton")}
          </button>
        </div>
        {probe.error && (!probe.field || probe.field === "bindPassword") && <ErrorBanner text={probe.error} />}
        {result && <TestResult r={result} />}

        <p className="muted small">{t("settings.ldap.hint")}</p>
        {save.error && !save.field && <ErrorBanner text={save.error} />}
        {save.error && save.field && save.field !== "mappings" && <ErrorBanner text={t("settings.sso.checkFields")} />}
        {saved && <div className="banner-ok">{t("common.saved")}</div>}
        <div className="row">
          <button className="btn btn-primary" disabled={save.busy}>
            {t("common.save")}
          </button>
        </div>
      </form>
    </section>
  );
}

function TestResult({ r }: { r: LDAPTest }) {
  const { t } = useTranslation();
  if (!r.user) return <div className="banner-ok">{t("settings.ldap.connected")}</div>;
  return (
    <div className={r.access ? "banner-ok" : "banner-warn"}>
      <div>
        <strong>{r.user.displayName || r.user.username}</strong> · <code>{r.user.dn}</code>
      </div>
      {r.passwordChecked && <div>{t("settings.ldap.passwordOk")}</div>}
      <div>
        {t("settings.ldap.foundGroups", { count: r.user.groups.length })}
        {r.user.groups.length > 0 && (
          <ul className="small">
            {r.user.groups.slice(0, 20).map((g) => (
              <li key={g}>
                <code>{g}</code>
              </li>
            ))}
          </ul>
        )}
      </div>
      <div className="strong">
        {r.access
          ? t("settings.ldap.result", {
              role: t(`roles.${r.role}`),
              tenants: r.tenants == null ? t("settings.users.allTenants") : r.tenants.join(", ") || t("settings.users.noTenants"),
            })
          : t("settings.ldap.noAccess")}
      </div>
    </div>
  );
}
