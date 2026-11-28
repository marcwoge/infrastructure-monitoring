// SPDX-License-Identifier: AGPL-3.0-only
// Two-factor authentication (TOTP) of the own account: setup, recovery codes, switching off.
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { api, type TOTPSetup, type TOTPStatus, type User } from "../api";
import { ErrorBanner, Field, formatDateTime, useAction } from "../ui";

const codeInput = { inputMode: "numeric", autoComplete: "one-time-code", pattern: "[0-9 ]{6,7}", maxLength: 7 } as const;

/** Shows recovery codes once, with copy and download. */
function RecoveryCodes({ codes, onDone }: { codes: string[]; onDone: () => void }) {
  const { t } = useTranslation();
  const [copied, setCopied] = useState(false);
  const text = codes.join("\n");
  return (
    <div className="callout" role="status">
      <div className="callout-title">{t("mfa.codesTitle")}</div>
      <p className="muted small">{t("mfa.codesNote")}</p>
      <ul className="recovery-codes">
        {codes.map((c) => (
          <li key={c}>
            <code>{c}</code>
          </li>
        ))}
      </ul>
      <div className="secret-row">
        <button type="button" className="btn" onClick={() => void navigator.clipboard?.writeText(text).then(() => setCopied(true))}>
          {copied ? t("common.copied") : t("common.copy")}
        </button>
        <a className="btn" download="recovery-codes.txt" href={"data:text/plain;charset=utf-8," + encodeURIComponent(text + "\n")}>
          {t("mfa.download")}
        </a>
        <button type="button" className="btn btn-primary" onClick={onDone}>
          {t("mfa.codesSaved")}
        </button>
      </div>
    </div>
  );
}

/** Password + current code, for changes to an enabled 2FA. */
function ConfirmForm(props: { label: string; danger?: boolean; onSubmit: (password: string, code: string) => Promise<unknown> }) {
  const { t } = useTranslation();
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const { busy, error, field, run } = useAction();
  const submit = (e: FormEvent) => {
    e.preventDefault();
    void run(async () => {
      await props.onSubmit(password, code);
      return true;
    }).then((ok) => {
      if (ok) {
        setPassword("");
        setCode("");
      }
    });
  };
  return (
    <form className="form form-inline" onSubmit={submit}>
      <Field label={t("auth.currentPassword")} error={field === "currentPassword" ? error : undefined}>
        <input type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
      </Field>
      <Field label={t("mfa.code")} error={field === "code" ? error : undefined}>
        <input {...codeInput} required value={code} onChange={(e) => setCode(e.target.value)} />
      </Field>
      <button className={props.danger ? "btn btn-danger" : "btn"} disabled={busy}>
        {props.label}
      </button>
      {error && !field && <ErrorBanner text={error} />}
    </form>
  );
}

export function TwoFactorPanel({ forced, onChange }: { forced?: boolean; onChange: (u: User) => void }) {
  const { t, i18n } = useTranslation();
  const [status, setStatus] = useState<TOTPStatus>();
  const [setup, setSetup] = useState<TOTPSetup>();
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [codes, setCodes] = useState<{ list: string[]; user?: User }>();
  const load = useAction();
  const act = useAction();

  const refresh = useCallback(() => void load.run(() => api.totp().then(setStatus)), []);
  useEffect(refresh, [refresh]);

  const start = (e: FormEvent) => {
    e.preventDefault();
    void act.run(() => api.totpSetup(password)).then((s) => {
      if (s) {
        setSetup(s);
        setPassword("");
      }
    });
  };
  const enable = (e: FormEvent) => {
    e.preventDefault();
    void act.run(() => api.totpEnable(code)).then((r) => {
      if (r) {
        setSetup(undefined);
        setCode("");
        setCodes({ list: r.recoveryCodes, user: r.user });
      }
    });
  };

  if (codes) {
    return (
      <RecoveryCodes
        codes={codes.list}
        onDone={() => {
          setCodes(undefined);
          refresh();
          if (codes.user) onChange(codes.user);
        }}
      />
    );
  }
  if (!status) return <ErrorBanner text={load.error} />;

  if (!status.enabled) {
    return (
      <>
        {forced ? <p className="muted">{t("mfa.forced")}</p> : <p className="muted small">{t("mfa.intro")}</p>}
        {!setup ? (
          <form className="form" onSubmit={start}>
            {act.error && !act.field && <ErrorBanner text={act.error} />}
            <Field label={t("auth.currentPassword")} error={act.field === "currentPassword" ? act.error : undefined}>
              <input type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
            </Field>
            <button className="btn btn-primary" disabled={act.busy}>
              {t("mfa.setup")}
            </button>
          </form>
        ) : (
          <form className="form" onSubmit={enable}>
            <ol className="steps small">
              <li>{t("mfa.step1")}</li>
              <li>{t("mfa.step2")}</li>
            </ol>
            <img src={setup.qr} alt={t("mfa.qrAlt")} className="totp-qr" width={220} height={220} />
            <details>
              <summary className="small">{t("mfa.manual")}</summary>
              <code className="secret">{setup.secret}</code>
            </details>
            {act.error && !act.field && <ErrorBanner text={act.error} />}
            <Field label={t("mfa.code")} hint={t("mfa.codeHint")} error={act.field === "code" ? act.error : undefined}>
              <input {...codeInput} required autoFocus value={code} onChange={(e) => setCode(e.target.value)} />
            </Field>
            <div className="secret-row">
              <button className="btn btn-primary" disabled={act.busy}>
                {t("mfa.activate")}
              </button>
              <button type="button" className="btn" onClick={() => setSetup(undefined)}>
                {t("common.cancel")}
              </button>
            </div>
          </form>
        )}
      </>
    );
  }

  return (
    <>
      <div className="banner-ok">{t("mfa.enabledSince", { time: formatDateTime(i18n.resolvedLanguage, status.enabledAt) })}</div>
      <p className={status.recoveryCodesLeft <= 2 ? "field-error" : "muted small"}>{t("mfa.codesLeft", { count: status.recoveryCodesLeft })}</p>
      <h3>{t("mfa.newCodes")}</h3>
      <ConfirmForm
        label={t("mfa.newCodesButton")}
        onSubmit={(pw, c) => api.totpRecoveryCodes(pw, c).then((r) => setCodes({ list: r.recoveryCodes }))}
      />
      <h3>{t("mfa.disable")}</h3>
      {status.required ? (
        <p className="muted small">{t("mfa.requiredByPolicy")}</p>
      ) : (
        <ConfirmForm
          danger
          label={t("mfa.disableButton")}
          onSubmit={(pw, c) =>
            api.totpDisable(pw, c).then((u) => {
              refresh();
              onChange(u);
            })
          }
        />
      )}
    </>
  );
}
