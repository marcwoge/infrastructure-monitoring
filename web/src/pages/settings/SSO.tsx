// SPDX-License-Identifier: AGPL-3.0-only
// Single sign-on with OpenID Connect.
import { useEffect, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { publicURL } from "../../base";
import { api, type OIDCInput, type OIDCMapping, type OIDCTest, type Role, type Tenant } from "../../api";
import { ErrorBanner, Field, useAction } from "../../ui";
import { TenantPicker } from "./Users";

const ROLES: Role[] = ["customer", "viewer", "operator", "admin"];
const callbackUrl = () => `${publicURL()}/api/v1/auth/oidc/callback`;

export function SSOSettings() {
  const { t } = useTranslation();
  const [o, setO] = useState<OIDCInput>();
  const [secretSet, setSecretSet] = useState(false);
  const [tenants, setTenants] = useState<Tenant[]>([]);
  const [saved, setSaved] = useState(false);
  const [test, setTest] = useState<OIDCTest>();
  const load = useAction();
  const save = useAction();
  const probe = useAction();

  useEffect(() => {
    void load.run(async () => {
      const [s, ts] = await Promise.all([api.oidcSettings(), api.tenants()]);
      const { secretSet: set, ...rest } = s;
      setO({ ...rest, redirectUrl: rest.redirectUrl || callbackUrl() });
      setSecretSet(set);
      setTenants(ts.tenants);
    });
  }, []);

  if (!o) return <ErrorBanner text={load.error} />;

  const change = (p: Partial<OIDCInput>) => {
    setSaved(false);
    setO({ ...o, ...p });
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const r = await save.run(() => api.saveOidcSettings(o));
    if (r) {
      const { secretSet: set, ...rest } = r;
      setO(rest);
      setSecretSet(set);
      setSaved(true);
    }
  };
  const err = (f: string) => (save.field === f ? save.error : undefined);

  return (
    <section className="card">
      <h2>{t("settings.sso.title")}</h2>
      <p className="muted small">{t("settings.sso.intro")}</p>
      <form className="form" onSubmit={submit}>
        <label className="check">
          <input type="checkbox" checked={o.enabled} onChange={(e) => change({ enabled: e.target.checked })} />
          {t("settings.sso.enabled")}
        </label>
        <Field label={t("settings.sso.displayName")} hint={t("settings.sso.displayNameHint")} error={err("displayName")}>
          <input value={o.displayName} maxLength={40} placeholder="Microsoft" onChange={(e) => change({ displayName: e.target.value })} />
        </Field>
        <Field label={t("settings.sso.issuer")} hint={t("settings.sso.issuerHint")} error={err("issuer") ?? probe.error}>
          <div className="secret-row">
            <input type="url" value={o.issuer} placeholder="https://login.microsoftonline.com/<tenant-id>/v2.0" onChange={(e) => change({ issuer: e.target.value })} />
            <button
              type="button"
              className="btn"
              disabled={probe.busy || !o.issuer}
              onClick={() => {
                setTest(undefined);
                void probe.run(() => api.testOidc(o.issuer)).then((r) => r && setTest(r));
              }}
            >
              {t("settings.sso.test")}
            </button>
          </div>
        </Field>
        {test && <div className="banner-ok">{t("settings.sso.testOk", { url: test.authorizationEndpoint })}</div>}
        <Field label={t("settings.sso.clientId")} error={err("clientId")}>
          <input value={o.clientId} autoComplete="off" onChange={(e) => change({ clientId: e.target.value })} />
        </Field>
        <Field
          label={t("settings.sso.clientSecret")}
          hint={secretSet ? t("settings.sso.secretKeptIssuer") : t("settings.sso.secretHint")}
          error={err("clientSecret")}
        >
          <div className="secret-row">
            <input
              type="password"
              autoComplete="new-password"
              value={o.clientSecret ?? ""}
              placeholder={secretSet ? "••••••••" : ""}
              onChange={(e) => change({ clientSecret: e.target.value || undefined })}
            />
            {secretSet && (
              <button type="button" className="btn" onClick={() => change({ clientSecret: "" })}>
                {t("settings.sso.secretRemove")}
              </button>
            )}
          </div>
        </Field>
        {o.clientSecret === "" && <p className="muted small">{t("settings.sso.secretWillBeRemoved")}</p>}
        <Field label={t("settings.sso.redirectUrl")} hint={t("settings.sso.redirectUrlHint")} error={err("redirectUrl")}>
          <input type="url" value={o.redirectUrl} onChange={(e) => change({ redirectUrl: e.target.value })} />
        </Field>
        <details>
          <summary className="small">{t("settings.sso.advanced")}</summary>
          <div className="form">
            <Field label={t("settings.sso.scopes")} hint={t("settings.sso.scopesHint")} error={err("scopes")}>
              <input value={o.scopes} placeholder="groups" onChange={(e) => change({ scopes: e.target.value })} />
            </Field>
            <Field label={t("settings.sso.usernameClaim")} hint={t("settings.sso.usernameClaimHint")} error={err("usernameClaim")}>
              <input value={o.usernameClaim} onChange={(e) => change({ usernameClaim: e.target.value })} />
            </Field>
            <Field label={t("settings.sso.groupsClaim")} hint={t("settings.sso.groupsClaimHint")} error={err("groupsClaim")}>
              <input value={o.groupsClaim} onChange={(e) => change({ groupsClaim: e.target.value })} />
            </Field>
          </div>
        </details>

        <h3>{t("settings.sso.mappings")}</h3>
        <p className="muted small">{t("settings.sso.mappingsIntro")}</p>
        {err("mappings") && <ErrorBanner text={err("mappings")} />}
        <GroupMappings tenants={tenants} value={o.mappings} onChange={(mappings) => change({ mappings })} placeholder={t("settings.sso.groupPlaceholder")} />
        <p className="muted small">{t("settings.sso.hint")}</p>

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

/** Groups → role and tenants, shared by single sign-on and directory sign-in. */
export function GroupMappings(props: { tenants: Tenant[]; value: OIDCMapping[]; onChange: (v: OIDCMapping[]) => void; placeholder: string }) {
  const { t } = useTranslation();
  const o = { mappings: props.value };
  const change = (p: { mappings: OIDCMapping[] }) => props.onChange(p.mappings);
  const setMapping = (i: number, p: Partial<OIDCMapping>) => change({ mappings: o.mappings.map((m, j) => (j === i ? { ...m, ...p } : m)) });
  const tenants = props.tenants;
  return (
    <>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{t("settings.sso.group")}</th>
                <th>{t("settings.users.role")}</th>
                <th>{t("settings.users.tenants")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {o.mappings.map((m, i) => (
                <tr key={i}>
                  <td>
                    <input
                      value={m.group}
                      required
                      aria-label={t("settings.sso.group")}
                      placeholder={props.placeholder}
                      onChange={(e) => setMapping(i, { group: e.target.value })}
                    />
                  </td>
                  <td>
                    <select value={m.role} aria-label={t("settings.users.role")} onChange={(e) => setMapping(i, { role: e.target.value as Role })}>
                      {ROLES.map((r) => (
                        <option key={r} value={r}>
                          {t(`roles.${r}`)}
                        </option>
                      ))}
                    </select>
                  </td>
                  <td>
                    {m.role === "admin" ? (
                      <span className="muted small">{t("settings.users.allTenantsAdmin")}</span>
                    ) : (
                      <TenantPicker tenants={tenants} value={m.tenants} noAll={m.role === "customer"} onChange={(v) => setMapping(i, { tenants: v })} />
                    )}
                  </td>
                  <td className="actions">
                    <button type="button" className="btn btn-small" onClick={() => change({ mappings: o.mappings.filter((_, j) => j !== i) })}>
                      {t("common.delete")}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="row">
          <button type="button" className="btn" onClick={() => change({ mappings: [...o.mappings, { group: "", role: "viewer", tenants: null }] })}>
            {t("settings.sso.addMapping")}
          </button>
        </div>
    </>
  );
}
