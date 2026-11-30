// SPDX-License-Identifier: AGPL-3.0-only
// Public status pages per tenant: components with public names, served without login under an unguessable slug.
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { api, type PublicStatus, type StatusComponent, type StatusMember, type StatusObjects, type StatusPage, type StatusPageInput, type Tenant } from "../../api";
import { publicURL } from "../../base";
import { ErrorBanner, Field, useAction } from "../../ui";
import { StatusView } from "../PublicStatus";

const KINDS: StatusMember["kind"][] = ["system", "device", "check"];
const HISTORY = [0, 30, 60, 90];

const pageURL = (p: StatusPage) => `${publicURL()}/status/${p.slug}`;

export function StatusPagesSettings() {
  const { t } = useTranslation();
  const [pages, setPages] = useState<StatusPage[]>([]);
  const [tenants, setTenants] = useState<Tenant[]>([]);
  const [editing, setEditing] = useState<StatusPage | "new">();
  const [preview, setPreview] = useState<{ id: number; data: PublicStatus }>();
  const list = useAction();

  const load = useCallback(() => {
    void list.run(async () => {
      const [p, ts] = await Promise.all([api.statusPages(), api.tenants()]);
      setPages(p.pages);
      setTenants(ts.tenants);
    });
  }, []);
  useEffect(load, [load]);

  const act = async (fn: () => Promise<unknown>) => {
    await list.run(fn);
    load();
  };

  return (
    <>
      <section className="card">
        <div className="card-head">
          <h2>{t("settings.statusPages.title")}</h2>
          {!editing && (
            <button type="button" className="btn btn-primary" disabled={tenants.length === 0} onClick={() => setEditing("new")}>
              {t("settings.statusPages.add")}
            </button>
          )}
        </div>
        <p className="muted small">{t("settings.statusPages.intro")}</p>
        {tenants.length === 0 && <p className="muted small">{t("settings.statusPages.noTenants")}</p>}
        <ErrorBanner text={list.error} />
        {pages.length > 0 && (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t("settings.statusPages.pageTitle")}</th>
                  <th>{t("hosts.col.tenant")}</th>
                  <th>{t("settings.statusPages.components")}</th>
                  <th>{t("settings.statusPages.address")}</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {pages.map((p) => (
                  <tr key={p.id}>
                    <td className="strong">
                      {p.title}{" "}
                      {p.enabled ? <span className="badge badge-up">{t("settings.statusPages.public")}</span> : <span className="badge badge-off">{t("settings.statusPages.off")}</span>}
                    </td>
                    <td>{p.tenant}</td>
                    <td className="num">{p.components.length}</td>
                    <td className="wrap small">
                      {p.enabled ? (
                        <a href={pageURL(p)} target="_blank" rel="noreferrer">
                          {pageURL(p)}
                        </a>
                      ) : (
                        <span className="muted">{pageURL(p)}</span>
                      )}
                    </td>
                    <td className="actions">
                      <button type="button" className="btn btn-small" onClick={() => void navigator.clipboard?.writeText(pageURL(p))}>
                        {t("common.copy")}
                      </button>
                      <button
                        type="button"
                        className="btn btn-small"
                        onClick={() =>
                          preview?.id === p.id ? setPreview(undefined) : void list.run(() => api.previewStatusPage(p.id).then((data) => setPreview({ id: p.id, data })))
                        }
                      >
                        {preview?.id === p.id ? t("settings.statusPages.closePreview") : t("settings.statusPages.preview")}
                      </button>
                      <button type="button" className="btn btn-small" onClick={() => setEditing(p)}>
                        {t("common.edit")}
                      </button>
                      <button
                        type="button"
                        className="btn btn-small btn-danger"
                        onClick={() => window.confirm(t("settings.statusPages.confirmDelete", { title: p.title })) && void act(() => api.deleteStatusPage(p.id))}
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
      </section>
      {editing && (
        <StatusPageEditor
          key={editing === "new" ? "new" : editing.id}
          page={editing === "new" ? undefined : editing}
          tenants={tenants}
          onClose={() => setEditing(undefined)}
          onSaved={(p) => {
            setEditing(p);
            setPreview(undefined);
            load();
          }}
        />
      )}
      {preview && (
        <section className="card status-preview">
          <h2>{t("settings.statusPages.previewTitle")}</h2>
          <p className="muted small">{t("settings.statusPages.previewHint")}</p>
          <StatusView data={preview.data} />
        </section>
      )}
    </>
  );
}

function StatusPageEditor(props: { page?: StatusPage; tenants: Tenant[]; onClose: () => void; onSaved: (p: StatusPage) => void }) {
  const { t } = useTranslation();
  const p = props.page;
  const [form, setForm] = useState<StatusPageInput>({
    tenant: p?.tenant ?? props.tenants[0]?.slug ?? "",
    slug: p?.slug ?? "",
    enabled: p?.enabled ?? false,
    title: p?.title ?? "",
    description: p?.description ?? "",
    components: p?.components ?? [],
    historyDays: p?.historyDays ?? 90,
  });
  const [objects, setObjects] = useState<StatusObjects>();
  const save = useAction();
  const side = useAction();
  const set = (patch: Partial<StatusPageInput>) => setForm((f) => ({ ...f, ...patch }));
  const setComponent = (i: number, c: StatusComponent) => set({ components: form.components.map((x, j) => (j === i ? c : x)) });

  useEffect(() => {
    if (form.tenant) void side.run(() => api.statusObjects(form.tenant).then(setObjects));
  }, [form.tenant]);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const r = await save.run(() => (p ? api.updateStatusPage(p.id, form) : api.createStatusPage(form)));
    if (r) props.onSaved(r);
  };

  const names: Record<StatusMember["kind"], { name: string; site?: string }[]> = {
    system: objects?.systems ?? [],
    device: objects?.devices ?? [],
    check: objects?.checks ?? [],
  };

  return (
    <section className="card">
      <h2>{p ? t("settings.statusPages.edit", { title: p.title }) : t("settings.statusPages.add")}</h2>
      <form className="form form-wide" onSubmit={submit}>
        {save.error && save.field !== "title" && save.field !== "slug" && <ErrorBanner text={save.error} />}
        <div className="form form-inline">
          <Field label={t("hosts.col.tenant")}>
            <select value={form.tenant} disabled={!!p} onChange={(e) => set({ tenant: e.target.value, components: [] })}>
              {props.tenants.map((tn) => (
                <option key={tn.slug} value={tn.slug}>
                  {tn.name}
                </option>
              ))}
            </select>
          </Field>
          <Field label={t("settings.statusPages.pageTitle")} error={save.field === "title" ? save.error : undefined}>
            <input required maxLength={100} value={form.title} onChange={(e) => set({ title: e.target.value })} />
          </Field>
          <Field label={t("settings.statusPages.slug")} hint={t("settings.statusPages.slugHint")} error={save.field === "slug" ? save.error : undefined}>
            <input value={form.slug} maxLength={64} placeholder={t("settings.statusPages.slugRandom")} onChange={(e) => set({ slug: e.target.value.trim() })} />
          </Field>
          <Field label={t("settings.statusPages.history")}>
            <select value={form.historyDays} onChange={(e) => set({ historyDays: Number(e.target.value) })}>
              {HISTORY.map((d) => (
                <option key={d} value={d}>
                  {d === 0 ? t("settings.statusPages.noHistory") : t("settings.statusPages.days", { count: d })}
                </option>
              ))}
            </select>
          </Field>
        </div>
        <Field label={t("settings.statusPages.description")} hint={t("settings.statusPages.descriptionHint")}>
          <textarea rows={2} maxLength={2000} value={form.description} onChange={(e) => set({ description: e.target.value })} />
        </Field>

        <h3>{t("settings.statusPages.components")}</h3>
        <p className="muted small">{t("settings.statusPages.componentsHint")}</p>
        {form.components.map((c, i) => (
          <fieldset key={i} className="status-component-edit">
            <div className="form form-inline">
              <Field label={t("settings.statusPages.publicName")}>
                <input required maxLength={100} value={c.name} onChange={(e) => setComponent(i, { ...c, name: e.target.value })} />
              </Field>
              <button type="button" className="btn btn-small btn-danger" onClick={() => set({ components: form.components.filter((_, j) => j !== i) })}>
                {t("common.delete")}
              </button>
            </div>
            <div className="status-members">
              {KINDS.map((k) =>
                names[k].length === 0 ? null : (
                  <div key={k}>
                    <div className="field-label">{t(`portal.kindsPlural.${k}`)}</div>
                    {names[k].map((o) => {
                      const on = c.members.some((m) => m.kind === k && m.name === o.name);
                      return (
                        <label key={o.name} className="check">
                          <input
                            type="checkbox"
                            checked={on}
                            onChange={() =>
                              setComponent(i, {
                                ...c,
                                members: on ? c.members.filter((m) => !(m.kind === k && m.name === o.name)) : [...c.members, { kind: k, name: o.name }],
                              })
                            }
                          />
                          {o.name}
                          {o.site && <span className="muted small"> ({o.site})</span>}
                        </label>
                      );
                    })}
                  </div>
                ),
              )}
            </div>
          </fieldset>
        ))}
        <div>
          <button type="button" className="btn" onClick={() => set({ components: [...form.components, { name: "", members: [] }] })}>
            {t("settings.statusPages.addComponent")}
          </button>
        </div>

        <label className="check">
          <input type="checkbox" checked={form.enabled} onChange={(e) => set({ enabled: e.target.checked })} />
          {t("settings.statusPages.enabled")}
        </label>
        <p className="muted small">{t("settings.statusPages.enabledHint")}</p>
        <div className="form-actions">
          <button className="btn btn-primary" disabled={save.busy}>
            {t("common.save")}
          </button>
          <button type="button" className="btn" onClick={props.onClose}>
            {t("common.cancel")}
          </button>
        </div>
      </form>

      {p && (
        <div className="form form-wide status-page-extras">
          <ErrorBanner text={side.error} />
          <Field label={t("settings.statusPages.logo")} hint={t("settings.statusPages.logoHint")}>
            <input
              type="file"
              accept="image/svg+xml,image/png,image/webp"
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) void side.run(() => api.putStatusLogo(p.id, f)).then((r) => r && props.onSaved(r));
              }}
            />
          </Field>
          <div className="form-actions">
            {p.hasLogo && (
              <button type="button" className="btn btn-small" onClick={() => void side.run(() => api.deleteStatusLogo(p.id)).then((r) => r && props.onSaved(r))}>
                {t("settings.statusPages.removeLogo")}
              </button>
            )}
            <button
              type="button"
              className="btn btn-small"
              onClick={() =>
                window.confirm(t("settings.statusPages.confirmRotate")) &&
                void side.run(() => api.rotateStatusSlug(p.id)).then((r) => {
                  if (r) {
                    set({ slug: r.slug });
                    props.onSaved(r);
                  }
                })
              }
            >
              {t("settings.statusPages.rotate")}
            </button>
          </div>
        </div>
      )}
    </section>
  );
}
