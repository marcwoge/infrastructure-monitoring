// SPDX-License-Identifier: AGPL-3.0-only
// Small shared UI building blocks.
import { useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { ApiError } from "./api";
import { safeLocale } from "./locale";

/** Translates an API error into a user-facing message. */
export function useErrorText() {
  const { t } = useTranslation();
  return (err: unknown): string => {
    if (err instanceof ApiError) {
      return t(`errors.${err.code}`, { defaultValue: err.message || t("errors.generic"), message: err.message });
    }
    return t("errors.generic");
  };
}

/** Runs async actions with busy state and error capture. */
export function useAction() {
  const errorText = useErrorText();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const [field, setField] = useState<string>();
  const run = async <T,>(fn: () => Promise<T>): Promise<T | undefined> => {
    setBusy(true);
    setError(undefined);
    setField(undefined);
    try {
      return await fn();
    } catch (e) {
      setError(errorText(e));
      if (e instanceof ApiError) setField(e.field);
      return undefined;
    } finally {
      setBusy(false);
    }
  };
  return { busy, error, field, run, clear: () => setError(undefined) };
}

export function Field(props: {
  label: string;
  hint?: string;
  error?: string;
  children: ReactNode;
}) {
  return (
    <label className="field">
      <span className="field-label">{props.label}</span>
      {props.children}
      {props.hint && !props.error && <span className="field-hint">{props.hint}</span>}
      {props.error && <span className="field-error">{props.error}</span>}
    </label>
  );
}

export function ErrorBanner({ text }: { text?: string }) {
  if (!text) return null;
  return (
    <div className="banner-error" role="alert">
      {text}
    </div>
  );
}

/** Shows a secret exactly once with a copy button. */
export function SecretCallout({ title, value, note, onClose }: { title: string; value: string; note?: string; onClose: () => void }) {
  const { t } = useTranslation();
  const [copied, setCopied] = useState(false);
  return (
    <div className="callout" role="status">
      <div className="callout-title">{title}</div>
      <div className="secret-row">
        <code className="secret">{value}</code>
        <button
          type="button"
          className="btn"
          onClick={() => {
            void navigator.clipboard?.writeText(value).then(() => setCopied(true));
          }}
        >
          {copied ? t("common.copied") : t("common.copy")}
        </button>
      </div>
      {note && <p className="muted small">{note}</p>}
      <button type="button" className="btn" onClick={onClose}>
        {t("common.done")}
      </button>
    </div>
  );
}

export function formatDateTime(lang: string | undefined, iso: string | null | undefined) {
  if (!iso) return "–";
  return new Intl.DateTimeFormat(safeLocale(lang), { dateStyle: "short", timeStyle: "short" }).format(new Date(iso));
}
