// SPDX-License-Identifier: AGPL-3.0-only
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { api, type MFAPolicy, type Role, type Tenant, type User } from "../../api";
import { ErrorBanner, Field, formatDateTime, SecretCallout, useAction } from "../../ui";

const ROLES: Role[] = ["admin", "operator", "viewer", "customer"];

export function UsersSettings() {
  const { t, i18n } = useTranslation();
  const [users, setUsers] = useState<User[]>([]);
  const [me, setMe] = useState<User>();
  const [secret, setSecret] = useState<{ user: string; password: string }>();
  const list = useAction();
  const form = useAction();
  const [username, setUsername] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [role, setRole] = useState<Role>("viewer");
  const [tenants, setTenants] = useState<Tenant[]>([]);
  const [access, setAccess] = useState<string[] | null>(null);

  const load = useCallback(() => {
    void list.run(async () => {
      const [u, m, ts] = await Promise.all([api.users(), api.me(), api.tenants()]);
      setUsers(u.users);
      setMe(m);
      setTenants(ts.tenants);
    });
  }, []);
  useEffect(load, [load]);

  const create = async (e: FormEvent) => {
    e.preventDefault();
    const r = await form.run(() => api.createUser({ username, displayName, role, tenants: access }));
    if (r) {
      setSecret({ user: r.user.username, password: r.temporaryPassword });
      setUsername("");
      setDisplayName("");
      setAccess(null);
      load();
    }
  };

  const act = async (fn: () => Promise<unknown>) => {
    await list.run(fn);
    load();
  };

  return (
    <>
      <section className="card">
        <h2>{t("settings.users.title")}</h2>
        <p className="muted small">{t("settings.users.intro")}</p>
        <ErrorBanner text={list.error} />
        {secret && (
          <SecretCallout
            title={t("settings.users.tempPassword", { user: secret.user })}
            value={secret.password}
            note={t("settings.users.tempPasswordNote")}
            onClose={() => setSecret(undefined)}
          />
        )}
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{t("settings.users.username")}</th>
                <th>{t("settings.users.displayName")}</th>
                <th>{t("settings.users.role")}</th>
                <th>{t("settings.users.tenants")}</th>
                <th>{t("settings.users.status")}</th>
                <th>{t("settings.users.lastLogin")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {users.map((u) => {
                const self = u.id === me?.id;
                return (
                  <tr key={u.id}>
                    <td className="strong">
                      {u.username}
                      {self && <span className="muted small"> ({t("settings.users.you")})</span>}
                    </td>
                    <td>{u.displayName || "–"}</td>
                    <td>
                      <select
                        value={u.role}
                        disabled={self}
                        aria-label={t("settings.users.role")}
                        onChange={(e) => void act(() => api.updateUser(u.id, { role: e.target.value as Role }))}
                      >
                        {ROLES.map((r) => (
                          <option key={r} value={r}>
                            {t(`roles.${r}`)}
                          </option>
                        ))}
                      </select>
                    </td>
                    <td>
                      {u.role === "admin" ? (
                        <span className="muted small">{t("settings.users.allTenantsAdmin")}</span>
                      ) : (
                        <TenantPicker
                          tenants={tenants}
                          value={u.tenants}
                          noAll={u.role === "customer"}
                          onChange={(v) => void act(() => api.updateUser(u.id, { tenants: v }))}
                        />
                      )}
                    </td>
                    <td>
                      {u.disabled ? (
                        <span className="badge badge-down">{t("settings.users.disabled")}</span>
                      ) : u.mustChangePassword ? (
                        <span className="badge badge-warn">{t("settings.users.pendingPassword")}</span>
                      ) : (
                        <span className="badge badge-up">{t("settings.users.active")}</span>
                      )}{" "}
                      {u.source === "oidc" && (
                        <span className="badge badge-info" title={t("settings.users.ssoHint")}>
                          {t("settings.users.sso")}
                        </span>
                      )}
                      {u.source === "ldap" && (
                        <span className="badge badge-info" title={t("settings.users.ldapHint")}>
                          {t("settings.users.ldap")}
                        </span>
                      )}{" "}
                      {u.source === "oidc" ? null : u.totpEnabled ? (
                        <span className="badge badge-info" title={t("settings.users.mfaOnHint")}>
                          {t("settings.users.mfaOn")}
                        </span>
                      ) : (
                        <span className="badge badge-off">{t("settings.users.mfaOff")}</span>
                      )}
                    </td>
                    <td className="num">{formatDateTime(i18n.resolvedLanguage, u.lastLoginAt)}</td>
                    <td className="actions">
                      {!self && (
                        <>
                          {u.source === "local" && (
                            <button
                              type="button"
                              className="btn btn-small"
                              onClick={() =>
                                void list.run(async () => {
                                  const r = await api.resetPassword(u.id);
                                  setSecret({ user: u.username, password: r.temporaryPassword });
                                  load();
                                })
                              }
                            >
                              {t("settings.users.resetPassword")}
                            </button>
                          )}
                          {u.totpEnabled && (
                            <button
                              type="button"
                              className="btn btn-small"
                              onClick={() => {
                                if (window.confirm(t("settings.users.confirmMfaReset", { user: u.username }))) void act(() => api.resetUserTotp(u.id));
                              }}
                            >
                              {t("settings.users.mfaReset")}
                            </button>
                          )}
                          <button type="button" className="btn btn-small" onClick={() => void act(() => api.updateUser(u.id, { disabled: !u.disabled }))}>
                            {u.disabled ? t("settings.users.enable") : t("settings.users.disable")}
                          </button>
                          <button
                            type="button"
                            className="btn btn-small btn-danger"
                            onClick={() => {
                              if (window.confirm(t("settings.users.confirmDelete", { user: u.username }))) void act(() => api.deleteUser(u.id));
                            }}
                          >
                            {t("common.delete")}
                          </button>
                        </>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      <MfaPolicy me={me} />

      <section className="card">
        <h2>{t("settings.users.create")}</h2>
        <form className="form form-inline" onSubmit={create}>
          {form.error && !form.field && <ErrorBanner text={form.error} />}
          <Field label={t("settings.users.username")} hint={t("settings.users.usernameHint")} error={form.field === "username" ? form.error : undefined}>
            <input required value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="off" />
          </Field>
          <Field label={t("settings.users.displayName")} error={form.field === "displayName" ? form.error : undefined}>
            <input value={displayName} onChange={(e) => setDisplayName(e.target.value)} />
          </Field>
          <Field label={t("settings.users.role")}>
            <select
              value={role}
              onChange={(e) => {
                const r = e.target.value as Role;
                setRole(r);
                // customers always see only selected tenants
                if (r === "customer" && access === null) setAccess([]);
              }}
            >
              {ROLES.map((r) => (
                <option key={r} value={r}>
                  {t(`roles.${r}`)}
                </option>
              ))}
            </select>
          </Field>
          {role !== "admin" && (
            <Field
              label={t("settings.users.tenants")}
              hint={role === "customer" ? t("settings.users.customerHint") : t("settings.users.tenantsHint")}
              error={form.field === "tenants" ? form.error : undefined}
            >
              <TenantPicker tenants={tenants} value={access} onChange={setAccess} noAll={role === "customer"} />
            </Field>
          )}
          <button className="btn btn-primary" disabled={form.busy}>
            {t("settings.users.createButton")}
          </button>
        </form>
      </section>
    </>
  );
}

const POLICIES: MFAPolicy[] = ["none", "admins", "all"];

/** Who has to use two-factor authentication. */
function MfaPolicy({ me }: { me?: User }) {
  const { t } = useTranslation();
  const [policy, setPolicy] = useState<MFAPolicy>();
  const [saved, setSaved] = useState(false);
  const { busy, error, run } = useAction();
  useEffect(() => void run(() => api.security().then((s) => setPolicy(s.requireMfa))), []);
  if (!policy) return null;
  return (
    <section className="card">
      <h2>{t("settings.users.mfaPolicy")}</h2>
      <p className="muted small">{t("settings.users.mfaPolicyIntro")}</p>
      <div className="form form-inline">
        <Field label={t("settings.users.mfaPolicyLabel")}>
          <select
            className="select-narrow"
            value={policy}
            disabled={busy}
            onChange={(e) => {
              const v = e.target.value as MFAPolicy;
              setSaved(false);
              void run(() => api.saveSecurity(v)).then((r) => {
                if (r) {
                  setPolicy(r.requireMfa);
                  setSaved(true);
                }
              });
            }}
          >
            {POLICIES.map((p) => (
              <option key={p} value={p}>
                {t(`settings.users.mfaPolicies.${p}`)}
              </option>
            ))}
          </select>
        </Field>
      </div>
      {!me?.totpEnabled && (
        <p className="muted small">
          {t("settings.users.mfaPolicyOwnFirst")} <a href="#/account">{t("auth.account")}</a>
        </p>
      )}
      <ErrorBanner text={error} />
      {saved && <div className="banner-ok">{t("common.saved")}</div>}
    </section>
  );
}

/** Tenant visibility: null = all tenants and the platform, otherwise only the selected tenants. */
/** noAll: only a selection of tenants (customers). */
export function TenantPicker(props: { tenants: Tenant[]; value: string[] | null; onChange: (v: string[] | null) => void; noAll?: boolean }) {
  const { tenants, value, onChange, noAll } = props;
  const { t } = useTranslation();
  const label = value === null ? t("settings.users.allTenants") : value.length === 0 ? t("settings.users.noTenants") : value.join(", ");
  return (
    <details className="picker">
      <summary className="btn btn-small">{label}</summary>
      <div className="picker-panel">
        {!noAll && (
          <label className="check">
            <input type="checkbox" checked={value === null} onChange={(e) => onChange(e.target.checked ? null : [])} />
            {t("settings.users.allTenants")}
          </label>
        )}
        {tenants.map((tn) => (
          <label key={tn.id} className="check">
            <input
              type="checkbox"
              disabled={value === null}
              checked={value === null || value.includes(tn.slug)}
              onChange={(e) => onChange(e.target.checked ? [...(value ?? []), tn.slug] : (value ?? []).filter((s) => s !== tn.slug))}
            />
            {tn.name} <span className="muted small">({tn.slug})</span>
          </label>
        ))}
        {tenants.length === 0 && <span className="muted small">{t("settings.users.noTenantsDefined")}</span>}
      </div>
    </details>
  );
}
