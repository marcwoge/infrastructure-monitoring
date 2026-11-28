// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api } from "../api";
import { plainHTTPPublic, publicURL } from "../base";

/** Warns when installers and tokens would travel over plain HTTP on a public address (no TLS proxy in front). */
export function PlainHTTPWarning() {
  const { t } = useTranslation();
  const origin = publicURL();
  if (!plainHTTPPublic(origin)) return null;
  return (
    <div className="banner-warn small" role="alert">
      {t("install.plainHttp", { url: origin })}
    </div>
  );
}

/**
 * One-line installers served by this Ironwatch instance (the token decides the tenant). With the security module
 * the Linux and Windows commands also carry the Wazuh enrollment password, inserted only on request (audited).
 */
export function InstallCommands({ token, kinds = ["linux", "windows", "collector"] }: { token?: string; kinds?: ("linux" | "windows" | "collector")[] }) {
  const { t } = useTranslation();
  const [site, setSite] = useState("");
  const [wazuh, setWazuh] = useState(false);
  const [password, setPassword] = useState<string>();
  const [busy, setBusy] = useState(false);
  const agents = kinds.includes("linux") || kinds.includes("windows");
  useEffect(() => {
    if (!agents) return;
    let live = true;
    api
      .integrations()
      .then((r) => live && setWazuh(r.settings.wazuh.enabled && !!r.wazuhEnrollmentPasswordKnown))
      .catch(() => undefined);
    return () => {
      live = false;
    };
  }, [agents]);
  const origin = publicURL();
  const tok = token ?? "iw_…";
  const s = site.trim() || t("install.sitePlaceholder");
  const pw = password ?? "…";
  const commands = {
    linux: `curl -fsSL ${origin}/install/linux.sh | sudo IRONWATCH_TOKEN=${tok} IRONWATCH_SITE=${s}${wazuh ? ` IRONWATCH_WAZUH_PASSWORD=${pw}` : ""} bash`,
    windows: `& ([scriptblock]::Create((irm ${origin}/install/windows.ps1))) -Token ${tok} -Site ${s}${wazuh ? ` -WazuhPassword ${pw}` : ""}`,
    collector: `curl -fsSL ${origin}/install/collector.sh | sudo IRONWATCH_TOKEN=${tok} IRONWATCH_SITE=${s} bash`,
  };
  const reveal = () => {
    setBusy(true);
    api
      .wazuhEnrollmentPassword()
      .then((r) => setPassword(r.password))
      .catch(() => undefined)
      .finally(() => setBusy(false));
  };
  return (
    <div className="install">
      <PlainHTTPWarning />
      <label className="field install-site">
        <span className="field-label">{t("install.site")}</span>
        <input value={site} onChange={(e) => setSite(e.target.value)} placeholder={t("install.sitePlaceholder")} />
        <span className="field-hint">{t("install.siteHint")}</span>
      </label>
      {wazuh && agents && (
        <div>
          {!password && (
            <button type="button" className="btn btn-small" disabled={busy} onClick={reveal}>
              {t("install.wazuhPassword")}
            </button>
          )}
          <p className="muted small">{t("install.wazuhPasswordHint")}</p>
        </div>
      )}
      {kinds.map((k) => (
        <div key={k}>
          <div className="field-label">{t(`install.${k}`)}</div>
          <CopyBlock text={commands[k]} />
          <p className="muted small">{t(`install.${k}Hint`)}</p>
        </div>
      ))}
    </div>
  );
}

export function CopyBlock({ text }: { text: string }) {
  const { t } = useTranslation();
  const [copied, setCopied] = useState(false);
  return (
    <div className="copy-block">
      <pre className="code">{text}</pre>
      <button type="button" className="btn btn-small" onClick={() => void navigator.clipboard?.writeText(text).then(() => setCopied(true))}>
        {copied ? t("common.copied") : t("common.copy")}
      </button>
    </div>
  );
}
