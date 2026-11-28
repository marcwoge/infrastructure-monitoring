// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useRef, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { api, type Branding, type BrandingAsset, type BrandingSettings } from "../../api";
import { url } from "../../base";
import { useBranding, useSetBranding } from "../../branding";
import { LANGUAGES } from "../../i18n";
import { ErrorBanner, Field, useAction } from "../../ui";

const EMPTY: BrandingSettings = {
  productName: "",
  companyName: "",
  primaryColor: "",
  accentColor: "",
  supportUrl: "",
  imprintUrl: "",
  privacyUrl: "",
  defaultLocale: "",
};

export function BrandingSettingsPage() {
  const { t } = useTranslation();
  const current = useBranding();
  const setBranding = useSetBranding();
  const [s, setS] = useState<BrandingSettings>(EMPTY);
  const [defaults, setDefaults] = useState<Branding>();
  const [saved, setSaved] = useState(false);
  const load = useAction();
  const save = useAction();
  const upload = useAction();

  useEffect(() => {
    void load.run(async () => {
      const r = await api.brandingSettings();
      setS({ ...EMPTY, ...r.settings });
      setDefaults(r.defaults);
    });
  }, []);

  const set = (k: keyof BrandingSettings) => (e: { target: { value: string } }) => {
    setSaved(false);
    setS({ ...s, [k]: e.target.value });
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const b = await save.run(() => api.saveBranding(s));
    if (b) {
      setBranding(b);
      setSaved(true);
    }
  };

  const fieldErr = (f: string) => (save.field === f ? save.error : undefined);

  return (
    <>
      <section className="card">
        <h2>{t("settings.branding.title")}</h2>
        <p className="muted small">{t("settings.branding.intro")}</p>
        <ErrorBanner text={load.error} />
        <form className="form" onSubmit={submit}>
          {save.error && !save.field && <ErrorBanner text={save.error} />}
          {saved && <div className="banner-ok">{t("common.saved")}</div>}
          <Field label={t("settings.branding.productName")} hint={t("settings.branding.defaultHint", { value: defaults?.productName ?? "" })} error={fieldErr("productName")}>
            <input value={s.productName} maxLength={60} onChange={set("productName")} placeholder={defaults?.productName} />
          </Field>
          <Field label={t("settings.branding.companyName")} error={fieldErr("companyName")}>
            <input value={s.companyName} maxLength={100} onChange={set("companyName")} />
          </Field>

          <details className="advanced">
            <summary>{t("settings.branding.advanced")}</summary>
            <div className="form-grid">
              <ColorField label={t("settings.branding.primaryColor")} value={s.primaryColor} fallback={defaults?.colors.primary} onChange={set("primaryColor")} error={fieldErr("primaryColor")} />
              <ColorField label={t("settings.branding.accentColor")} value={s.accentColor} fallback={defaults?.colors.accent} onChange={set("accentColor")} error={fieldErr("accentColor")} />
              <Field label={t("settings.branding.defaultLocale")} error={fieldErr("defaultLocale")}>
                <select value={s.defaultLocale} onChange={set("defaultLocale")}>
                  <option value="">{t("settings.branding.localeDefault")}</option>
                  {LANGUAGES.map((l) => (
                    <option key={l.code} value={l.code}>
                      {l.label}
                    </option>
                  ))}
                </select>
              </Field>
              <Field label={t("settings.branding.imprintUrl")} error={fieldErr("imprintUrl")}>
                <input type="url" value={s.imprintUrl} onChange={set("imprintUrl")} placeholder="https://" />
              </Field>
              <Field label={t("settings.branding.privacyUrl")} error={fieldErr("privacyUrl")}>
                <input type="url" value={s.privacyUrl} onChange={set("privacyUrl")} placeholder="https://" />
              </Field>
              <Field label={t("settings.branding.supportUrl")} error={fieldErr("supportUrl")}>
                <input type="url" value={s.supportUrl} onChange={set("supportUrl")} placeholder="https://" />
              </Field>
            </div>
          </details>

          <button className="btn btn-primary" disabled={save.busy}>
            {t("common.save")}
          </button>
        </form>
      </section>

      <section className="card">
        <h2>{t("settings.branding.logos")}</h2>
        <p className="muted small">{t("settings.branding.logosIntro")}</p>
        <ErrorBanner text={upload.error} />
        <div className="asset-grid">
          <AssetSlot name="logo" label={t("settings.branding.logo")} url={current.logoUrl} custom={current.logoUrl.startsWith("/api/")} action={upload} />
          <AssetSlot name="logo-dark" label={t("settings.branding.logoDark")} url={current.logoDarkUrl} custom={!!current.logoDarkUrl} action={upload} dark />
          <AssetSlot name="favicon" label={t("settings.branding.favicon")} url={current.faviconUrl} custom={current.faviconUrl.includes("/favicon?")} action={upload} />
        </div>
      </section>
    </>
  );
}

function ColorField(props: { label: string; value: string; fallback?: string; error?: string; onChange: (e: { target: { value: string } }) => void }) {
  const { t } = useTranslation();
  return (
    <Field label={props.label} error={props.error}>
      <div className="color-row">
        <input type="color" value={props.value || props.fallback || "#000000"} onChange={props.onChange} aria-label={props.label} />
        <input value={props.value} onChange={props.onChange} placeholder={props.fallback} pattern="#[0-9a-fA-F]{6}" />
        {props.value && (
          <button type="button" className="btn btn-small" onClick={() => props.onChange({ target: { value: "" } })}>
            {t("settings.branding.reset")}
          </button>
        )}
      </div>
    </Field>
  );
}

function AssetSlot(props: { name: BrandingAsset; label: string; url?: string; custom: boolean; dark?: boolean; action: ReturnType<typeof useAction> }) {
  const { t } = useTranslation();
  const setBranding = useSetBranding();
  const input = useRef<HTMLInputElement>(null);
  const accept = props.name === "favicon" ? "image/svg+xml,image/png,image/webp,image/x-icon,.ico" : "image/svg+xml,image/png,image/webp";

  return (
    <div className="asset">
      <div className="field-label">{props.label}</div>
      <div className={props.dark ? "asset-preview asset-preview-dark" : "asset-preview"}>
        {props.url ? <img src={url(props.url)} alt="" /> : <span className="muted small">{t("settings.branding.none")}</span>}
      </div>
      <div className="asset-actions">
        <input
          ref={input}
          type="file"
          accept={accept}
          hidden
          onChange={(e) => {
            const f = e.target.files?.[0];
            e.target.value = "";
            if (f) void props.action.run(() => api.uploadBrandingAsset(props.name, f)).then((b) => b && setBranding(b));
          }}
        />
        <button type="button" className="btn btn-small" disabled={props.action.busy} onClick={() => input.current?.click()}>
          {t("settings.branding.upload")}
        </button>
        {props.custom && (
          <button
            type="button"
            className="btn btn-small btn-danger"
            disabled={props.action.busy}
            onClick={() => void props.action.run(() => api.deleteBrandingAsset(props.name)).then((b) => b && setBranding(b))}
          >
            {t("settings.branding.remove")}
          </button>
        )}
      </div>
    </div>
  );
}
