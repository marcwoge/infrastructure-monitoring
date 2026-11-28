// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { api, type User } from "../api";
import { url } from "../base";
import { useBranding } from "../branding";
import { ErrorBanner, Field, useAction } from "../ui";

export function AuthLayout({ children }: { children: ReactNode }) {
  const b = useBranding();
  const { t } = useTranslation();
  return (
    <div className="auth-page">
      <div className="auth-card">
        <div className="auth-brand">
          <img src={url(b.logoUrl)} alt="" className="auth-logo" />
          <div>
            <div className="brand-name">{b.productName}</div>
            <div className="brand-sub">{t("app.subtitle")}</div>
          </div>
        </div>
        {children}
      </div>
    </div>
  );
}

export function LoginPage({ onLogin }: { onLogin: (u: User) => void }) {
  const { t } = useTranslation();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [mfa, setMfa] = useState(false);
  const [recovery, setRecovery] = useState(false);
  const [code, setCode] = useState("");
  const { busy, error, run, clear } = useAction();
  const [sso, setSso] = useState<{ enabled: boolean; displayName: string }>();
  // set by the single sign-on callback: /?sso_error=<reason>
  const [ssoError] = useState(() => new URLSearchParams(window.location.search).get("sso_error"));

  useEffect(() => {
    api.oidcPublic().then(setSso, () => undefined);
    if (ssoError) window.history.replaceState(null, "", window.location.pathname + window.location.hash);
  }, []);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const r = await run(() => api.login(username, password));
    if (!r) return;
    if ("mfaRequired" in r) {
      setPassword("");
      setMfa(true);
    } else onLogin(r);
  };

  const submitCode = async (e: FormEvent) => {
    e.preventDefault();
    const u = await run(() => api.loginMfa(recovery ? { recoveryCode: code } : { code }));
    if (u) onLogin(u);
    else setCode("");
  };

  if (mfa) {
    return (
      <AuthLayout>
        <h1 className="auth-title">{t("mfa.loginTitle")}</h1>
        <form onSubmit={submitCode} className="form">
          <p className="muted small">{recovery ? t("mfa.loginRecoveryHint") : t("mfa.loginHint")}</p>
          <ErrorBanner text={error} />
          <Field label={recovery ? t("mfa.recoveryCode") : t("mfa.code")}>
            {recovery ? (
              <input key="rc" autoComplete="off" autoFocus required value={code} onChange={(e) => setCode(e.target.value)} placeholder="xxxxx-xxxxx" />
            ) : (
              <input key="otp" inputMode="numeric" autoComplete="one-time-code" autoFocus required maxLength={7} value={code} onChange={(e) => setCode(e.target.value)} />
            )}
          </Field>
          <button className="btn btn-primary" disabled={busy}>
            {t("auth.login")}
          </button>
          <button
            type="button"
            className="btn btn-link"
            onClick={() => {
              setRecovery(!recovery);
              setCode("");
              clear();
            }}
          >
            {recovery ? t("mfa.useApp") : t("mfa.useRecovery")}
          </button>
          <button
            type="button"
            className="btn btn-link"
            onClick={() => {
              setMfa(false);
              setRecovery(false);
              setCode("");
              clear();
            }}
          >
            {t("mfa.back")}
          </button>
        </form>
      </AuthLayout>
    );
  }

  return (
    <AuthLayout>
      <h1 className="auth-title">{t("auth.loginTitle")}</h1>
      {sso?.enabled && (
        <div className="form">
          <a className="btn btn-primary btn-block" href={url("/api/v1/auth/oidc/start")}>
            {t("sso.button", { name: sso.displayName || t("sso.defaultName") })}
          </a>
          <div className="divider muted small">{t("sso.or")}</div>
        </div>
      )}
      <form onSubmit={submit} className="form">
        {ssoError && !error && <ErrorBanner text={t(`sso.errors.${ssoError}`, { defaultValue: t("sso.errors.generic") })} />}
        <ErrorBanner text={error} />
        <Field label={t("auth.username")}>
          <input autoComplete="username" autoFocus required value={username} onChange={(e) => setUsername(e.target.value)} />
        </Field>
        <Field label={t("auth.password")}>
          <input type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
        </Field>
        <button className="btn btn-primary" disabled={busy}>
          {t("auth.login")}
        </button>
      </form>
    </AuthLayout>
  );
}

export function ChangePasswordForm({ forced, onDone }: { forced?: boolean; onDone: (u: User) => void }) {
  const { t } = useTranslation();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [repeat, setRepeat] = useState("");
  const [mismatch, setMismatch] = useState(false);
  const [saved, setSaved] = useState(false);
  const { busy, error, field, run } = useAction();

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setSaved(false);
    if (next !== repeat) {
      setMismatch(true);
      return;
    }
    setMismatch(false);
    const u = await run(() => api.changePassword(current, next));
    if (u) {
      setCurrent("");
      setNext("");
      setRepeat("");
      setSaved(true);
      onDone(u);
    }
  };

  return (
    <form onSubmit={submit} className="form">
      {forced && <p className="muted">{t("auth.mustChange")}</p>}
      {error && !field && <ErrorBanner text={error} />}
      {saved && <div className="banner-ok">{t("auth.passwordChanged")}</div>}
      <Field label={t("auth.currentPassword")} error={field === "currentPassword" ? error : undefined}>
        <input type="password" autoComplete="current-password" required value={current} onChange={(e) => setCurrent(e.target.value)} />
      </Field>
      <Field label={t("auth.newPassword")} hint={t("auth.passwordHint")} error={field === "newPassword" ? error : undefined}>
        <input type="password" autoComplete="new-password" required minLength={10} value={next} onChange={(e) => setNext(e.target.value)} />
      </Field>
      <Field label={t("auth.repeatPassword")} error={mismatch ? t("auth.passwordMismatch") : undefined}>
        <input type="password" autoComplete="new-password" required value={repeat} onChange={(e) => setRepeat(e.target.value)} />
      </Field>
      <button className="btn btn-primary" disabled={busy}>
        {t("auth.changePassword")}
      </button>
    </form>
  );
}
