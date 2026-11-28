// SPDX-License-Identifier: AGPL-3.0-only
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { api, type AgentToken, type AgentTokenKind, type Tenant } from "../../api";
import { InstallCommands } from "../../components/InstallCommands";
import { ErrorBanner, Field, formatDateTime, SecretCallout, useAction } from "../../ui";

export function TenantsSettings() {
  const { t, i18n } = useTranslation();
  const [tenants, setTenants] = useState<Tenant[]>([]);
  const [tokens, setTokens] = useState<AgentToken[]>([]);
  const [newToken, setNewToken] = useState<{ token: string; kind: AgentTokenKind }>();
  const list = useAction();
  const tenantForm = useAction();
  const tokenForm = useAction();
  const [slug, setSlug] = useState("");
  const [name, setName] = useState("");
  const [tokenTenant, setTokenTenant] = useState<number>();
  const [tokenName, setTokenName] = useState("");
  const [tokenKind, setTokenKind] = useState<AgentTokenKind>("server");

  const load = useCallback(() => {
    void list.run(async () => {
      const [ts, ks] = await Promise.all([api.tenants(), api.agentTokens()]);
      setTenants(ts.tenants);
      setTokens(ks.tokens);
      setTokenTenant((cur) => cur ?? ts.tenants[0]?.id);
    });
  }, []);
  useEffect(load, [load]);

  const createTenant = async (e: FormEvent) => {
    e.preventDefault();
    if (await tenantForm.run(() => api.createTenant(slug, name))) {
      setSlug("");
      setName("");
      load();
    }
  };

  const createToken = async (e: FormEvent) => {
    e.preventDefault();
    if (!tokenTenant) return;
    const r = await tokenForm.run(() => api.createAgentToken(tokenTenant, tokenName, tokenKind));
    if (r) {
      setNewToken({ token: r.token, kind: tokenKind });
      setTokenName("");
      load();
    }
  };

  return (
    <>
      <section className="card">
        <h2>{t("settings.tenants.title")}</h2>
        <p className="muted small">{t("settings.tenants.intro")}</p>
        <ErrorBanner text={list.error} />
        {tenants.length > 0 && (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t("settings.tenants.name")}</th>
                  <th>{t("settings.tenants.slug")}</th>
                  <th>{t("settings.tenants.activeTokens")}</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {tenants.map((tn) => (
                  <tr key={tn.id}>
                    <td className="strong">{tn.name}</td>
                    <td>
                      <code>{tn.slug}</code>
                    </td>
                    <td className="num">{tn.activeTokens}</td>
                    <td className="actions">
                      <button
                        type="button"
                        className="btn btn-small btn-danger"
                        onClick={() => {
                          if (window.confirm(t("settings.tenants.confirmDelete", { name: tn.name })))
                            void list.run(() => api.deleteTenant(tn.id)).then(load);
                        }}
                      >
                        {t("common.delete")}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <form className="form form-inline" onSubmit={createTenant}>
          {tenantForm.error && !tenantForm.field && <ErrorBanner text={tenantForm.error} />}
          <Field label={t("settings.tenants.name")} error={tenantForm.field === "name" ? tenantForm.error : undefined}>
            <input
              required
              value={name}
              onChange={(e) => {
                setName(e.target.value);
                if (!slug || slug === slugify(name)) setSlug(slugify(e.target.value));
              }}
            />
          </Field>
          <Field label={t("settings.tenants.slug")} hint={t("settings.tenants.slugHint")} error={tenantForm.field === "slug" ? tenantForm.error : undefined}>
            <input required value={slug} onChange={(e) => setSlug(e.target.value)} />
          </Field>
          <button className="btn btn-primary" disabled={tenantForm.busy}>
            {t("settings.tenants.create")}
          </button>
        </form>
      </section>

      <section className="card">
        <h2>{t("settings.tokens.title")}</h2>
        <p className="muted small">{t("settings.tokens.intro")}</p>
        {newToken && (
          <>
            <SecretCallout title={t("settings.tokens.created")} value={newToken.token} note={t("settings.tokens.createdNote")} onClose={() => setNewToken(undefined)} />
            <InstallCommands token={newToken.token} kinds={newToken.kind === "collector" ? ["collector"] : ["linux", "windows"]} />
          </>
        )}
        {tenants.length === 0 ? (
          <p className="muted">{t("settings.tokens.needTenant")}</p>
        ) : (
          <form className="form form-inline" onSubmit={createToken}>
            {tokenForm.error && !tokenForm.field && <ErrorBanner text={tokenForm.error} />}
            <Field label={t("settings.tokens.tenant")} error={tokenForm.field === "tenantId" ? tokenForm.error : undefined}>
              <select value={tokenTenant} onChange={(e) => setTokenTenant(Number(e.target.value))}>
                {tenants.map((tn) => (
                  <option key={tn.id} value={tn.id}>
                    {tn.name}
                  </option>
                ))}
              </select>
            </Field>
            <Field label={t("settings.tokens.kind")} hint={t("settings.tokens.kindHint")} error={tokenForm.field === "kind" ? tokenForm.error : undefined}>
              <select value={tokenKind} onChange={(e) => setTokenKind(e.target.value as AgentTokenKind)}>
                <option value="server">{t("settings.tokens.kinds.server")}</option>
                <option value="collector">{t("settings.tokens.kinds.collector")}</option>
              </select>
            </Field>
            <Field label={t("settings.tokens.name")} hint={t("settings.tokens.nameHint")} error={tokenForm.field === "name" ? tokenForm.error : undefined}>
              <input required value={tokenName} onChange={(e) => setTokenName(e.target.value)} />
            </Field>
            <button className="btn btn-primary" disabled={tokenForm.busy}>
              {t("settings.tokens.create")}
            </button>
          </form>
        )}
        {tokens.length > 0 && (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t("settings.tokens.name")}</th>
                  <th>{t("settings.tokens.tenant")}</th>
                  <th>{t("settings.tokens.kind")}</th>
                  <th>{t("settings.tokens.token")}</th>
                  <th>{t("settings.tokens.usedBy")}</th>
                  <th>{t("settings.tokens.lastUsed")}</th>
                  <th>{t("settings.users.status")}</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {tokens.map((k) => (
                  <tr key={k.id} className={k.revokedAt ? "row-muted" : undefined}>
                    <td className="strong">{k.name}</td>
                    <td>
                      <code>{k.tenantSlug}</code>
                    </td>
                    <td className="small">
                      {k.kind === "any" ? (
                        <span className="warn-text" title={t("settings.tokens.anyHint")}>
                          {t("settings.tokens.kinds.any")}
                        </span>
                      ) : (
                        t(`settings.tokens.kinds.${k.kind}`)
                      )}
                    </td>
                    <td>
                      <code>{k.prefix}…</code>
                    </td>
                    <td className="small wrap">{k.agents.length ? k.agents.join(", ") : "–"}</td>
                    <td className="num">{formatDateTime(i18n.resolvedLanguage, k.lastUsedAt)}</td>
                    <td>
                      {k.revokedAt ? (
                        <span className="badge badge-down">{t("settings.tokens.revoked")}</span>
                      ) : (
                        <span className="badge badge-up">{t("settings.users.active")}</span>
                      )}
                    </td>
                    <td className="actions">
                      {!k.revokedAt && (
                        <button
                          type="button"
                          className="btn btn-small btn-danger"
                          onClick={() => {
                            if (window.confirm(t("settings.tokens.confirmRevoke", { name: k.name })))
                              void list.run(() => api.revokeAgentToken(k.id)).then(load);
                          }}
                        >
                          {t("settings.tokens.revoke")}
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}

function slugify(s: string) {
  return s
    .toLowerCase()
    .normalize("NFKD")
    .replace(/[̀-ͯ]/g, "")
    .replace(/ß/g, "ss")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 63);
}
