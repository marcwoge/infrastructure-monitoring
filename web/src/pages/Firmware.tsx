// SPDX-License-Identifier: AGPL-3.0-only
import { useCallback, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, type FirmwareMatching, type FirmwareVuln, type InventoryItem, type VulnSeverity } from "../api";
import { Empty } from "../components/widgets";
import { formatDateTime, useErrorText } from "../ui";
import { usePoll } from "../usePoll";
import { ExploitBadges, formatEPSS, VulnBadge, VulnCounts } from "./Security";

const SEVERITIES: VulnSeverity[] = ["critical", "high", "medium", "low", "pending"];

/** The vendor of an item: as the package reports it, else from the NVD product it was matched with. */
export function firmwareVendor(it: Pick<InventoryItem, "vendor" | "matchedCpe">): string {
  if (it.vendor) return it.vendor;
  const parts = (it.matchedCpe ?? "").split(":");
  return parts.length > 4 ? parts[3] : "";
}

function itemName(it: InventoryItem): string {
  return [firmwareVendor(it), it.product].filter(Boolean).join(" ") || it.kind;
}

/** Assessment of an item: vulnerability counts once assessed, otherwise why it is not. */
function Assessment({ it }: { it: InventoryItem }) {
  const { t } = useTranslation();
  if (it.status !== "assessed") {
    return (
      <span className="badge badge-info" title={t(`security.firmware.status.${it.status}Hint`)}>
        {t(`security.firmware.status.${it.status}`)}
      </span>
    );
  }
  const pending = it.vulns.pending ?? 0;
  return (
    <span className="nowrap">
      <VulnCounts counts={it.vulns} />
      {pending > 0 && (
        <>
          {" "}
          <span className="badge badge-info" title={t("security.firmware.pendingHint")}>
            {t("security.firmware.pendingCount", { count: pending })}
          </span>
        </>
      )}
      {it.possible > 0 && (
        <>
          {" "}
          <span className="badge badge-info" title={t("security.firmware.possibleHint")}>
            {t("security.firmware.possibleCount", { count: it.possible })}
          </span>
        </>
      )}
      {it.exploited.length > 0 && (
        <>
          {" "}
          <span className="badge badge-down" title={it.exploited.join(", ")}>
            {t("security.intel.kev")}
          </span>
        </>
      )}
      {it.incomplete && (
        <>
          {" "}
          <span className="badge badge-warn" title={t("security.firmware.incompleteHint")}>
            {t("security.firmware.incomplete")}
          </span>
        </>
      )}
      {it.stale && (
        <>
          {" "}
          <span className="badge badge-warn" title={t("security.firmware.staleHint")}>
            {t("security.firmware.staleBadge")}
          </span>
        </>
      )}
    </span>
  );
}

function MatchingNote({ s }: { s?: FirmwareMatching }) {
  const { t } = useTranslation();
  if (!s) return null;
  if (!s.enabled) return <p className="muted small">{t("security.firmware.disabled")}</p>;
  if (s.stale > 0) return <p className="small field-error">{t("security.firmware.stale", { count: s.stale })}</p>;
  if (s.failed > 0) return <p className="small field-error">{t("security.firmware.failed", { count: s.failed })}</p>;
  if (s.products > s.loaded) return <p className="muted small">{t("security.firmware.loading")}</p>;
  return null;
}

function ItemTable({ items, withHost }: { items: InventoryItem[]; withHost?: boolean }) {
  const { t, i18n } = useTranslation();
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            {withHost && <th>{t("security.col.system")}</th>}
            <th>{t("security.firmware.product")}</th>
            <th>{t("security.firmware.model")}</th>
            <th>{t("security.firmware.version")}</th>
            <th title={t("security.vulnLegend")}>{t("security.firmware.assessment")}</th>
          </tr>
        </thead>
        <tbody>
          {items.map((it) => (
            <tr key={it.id}>
              {withHost && <td className="strong">{it.hostId ? <a href={`#/hosts/${it.hostId}`}>{it.host}</a> : it.host}</td>}
              <td>
                {itemName(it)}
                {it.component && <div className="muted small">{it.component}</div>}
                {!it.current && <div className="muted small" title={t("security.firmware.notCurrentHint")}>{t("security.firmware.notCurrent")}</div>}
              </td>
              <td className="small">
                {it.model || "–"}
                {it.serial && <div className="muted">{it.serial}</div>}
              </td>
              <td className="small" title={it.matchVersion && it.matchVersion !== it.version ? t("security.firmware.compared", { version: it.matchVersion }) : undefined}>
                {it.version}
                <div className="muted">{t("security.firmware.since", { date: formatDateTime(i18n.resolvedLanguage, it.versionSince) })}</div>
              </td>
              <td>
                <Assessment it={it} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function VulnTable({ vulns, withDevice }: { vulns: FirmwareVuln[]; withDevice?: boolean }) {
  const { t, i18n } = useTranslation();
  const lang = i18n.resolvedLanguage;
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>CVE</th>
            <th>{t("security.col.severity")}</th>
            <th className="num">CVSS</th>
            <th title={t("security.intel.exploitHint")}>{t("security.intel.col")}</th>
            <th className="num" title={t("security.intel.epssHint")}>
              EPSS
            </th>
            <th>{t("security.firmware.fixedIn")}</th>
            <th>{withDevice ? t("security.firmware.device") : t("security.firmware.product")}</th>
          </tr>
        </thead>
        <tbody>
          {vulns.map((v) => (
            <tr key={`${v.item.id}|${v.id}`}>
              <td className="strong nowrap" title={v.title}>
                <a href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(v.id)}`} target="_blank" rel="noreferrer">
                  {v.id}
                </a>
              </td>
              <td>
                <VulnBadge severity={v.severity} />
                {v.possible && (
                  <div>
                    <span className="badge badge-info" title={t("security.firmware.possibleHint")}>
                      {t("security.firmware.possible")}
                    </span>
                  </div>
                )}
              </td>
              <td className="num">{v.score ? v.score.toFixed(1) : "–"}</td>
              <td>
                <ExploitBadges intel={v.intel} />
              </td>
              <td className="num nowrap" title={v.intel?.epssScored ? t("security.intel.percentile", { p: Math.round((v.intel.epssPercentile ?? 0) * 100) }) : undefined}>
                {v.intel?.epssScored ? formatEPSS(lang, v.intel.epss) : "–"}
              </td>
              <td className="small">{v.fixed ? <span className="badge badge-up">{v.fixed}</span> : <span className="muted">{t("security.firmware.noFix")}</span>}</td>
              <td className="small">
                {withDevice && <div className="strong">{v.item.hostId ? <a href={`#/hosts/${v.item.hostId}`}>{v.item.host}</a> : v.item.host}</div>}
                {itemName(v.item)} <span className="muted">{v.item.version}</span>
                {v.item.component && <div className="muted">{v.item.component}</div>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** Security page: firmware of devices monitored by extension packages and its vulnerabilities (NVD). */
export function DeviceFirmwareCard() {
  const { t } = useTranslation();
  const errorText = useErrorText();
  const fetchItems = useCallback(() => api.firmware(), []);
  const inv = usePoll(fetchItems, 300_000);
  const [vendor, setVendor] = useState("");
  const [kind, setKind] = useState("");
  const [affected, setAffected] = useState(false);
  const [exploited, setExploited] = useState(false);
  const [sev, setSev] = useState<VulnSeverity[]>(["critical", "high"]);
  const [text, setText] = useState("");
  const fetchVulns = useCallback(
    () =>
      api.firmwareVulns({
        severity: exploited ? undefined : sev.join(",") || undefined,
        vendor: vendor || undefined,
        q: text || undefined,
        exploited: exploited ? "1" : undefined,
      }),
    [sev, text, exploited, vendor],
  );
  const vulns = usePoll(fetchVulns, 300_000);
  const d = inv.data;
  if (!d || d.items.length === 0) return null; // no package reports an inventory yet
  const vendors = [...new Set(d.items.map(firmwareVendor).filter(Boolean))].sort((a, b) => a.localeCompare(b));
  const kinds = [...new Set(d.items.map((it) => it.kind))].sort();
  const shown = d.items.filter(
    (it) =>
      (!vendor || firmwareVendor(it) === vendor) &&
      (!kind || it.kind === kind) &&
      (!affected || (it.status === "assessed" && (it.possible > 0 || Object.values(it.vulns).some((n) => (n ?? 0) > 0)))),
  );
  const notAssessed = d.items.filter((it) => it.status !== "assessed").length;
  const toggle = (s: VulnSeverity) => setSev(sev.includes(s) ? sev.filter((x) => x !== s) : [...sev, s]);

  return (
    <section className="card section" id="firmware">
      <div className="card-head">
        <h2>{t("security.firmware.title")}</h2>
        <div className="filters">
          <select value={vendor} onChange={(e) => setVendor(e.target.value)} aria-label={t("security.firmware.vendor")}>
            <option value="">{t("security.firmware.allVendors")}</option>
            {vendors.map((v) => (
              <option key={v} value={v}>
                {v}
              </option>
            ))}
          </select>
          <select value={kind} onChange={(e) => setKind(e.target.value)} aria-label={t("security.firmware.kind")}>
            <option value="">{t("security.firmware.allKinds")}</option>
            {kinds.map((k) => (
              <option key={k} value={k}>
                {t(`security.firmware.kinds.${k}`)}
              </option>
            ))}
          </select>
          <label className="check small">
            <input type="checkbox" checked={affected} onChange={(e) => setAffected(e.target.checked)} />
            {t("security.firmware.onlyAffected")}
          </label>
        </div>
      </div>
      <p className="muted small">{t("security.firmware.hint")}</p>
      <MatchingNote s={d.status} />
      {notAssessed > 0 && <p className="muted small">{t("security.firmware.notAssessed", { count: notAssessed })}</p>}
      {inv.error && <div className="banner-error">{errorText(inv.error)}</div>}
      {shown.length === 0 ? <Empty>{t("security.firmware.noneShown")}</Empty> : <ItemTable items={shown} withHost />}
      <div className="subsection">
        <div className="card-head">
          <h3>{t("security.firmware.vulns")}</h3>
          <div className="filters">
            <label className="check small">
              <input type="checkbox" checked={exploited} onChange={(e) => setExploited(e.target.checked)} />
              {t("security.intel.onlyExploited")}
            </label>
            <div className="segmented" role="group" aria-label={t("security.col.severity")}>
              {SEVERITIES.map((s) => (
                <button key={s} type="button" disabled={exploited} className={sev.includes(s) && !exploited ? "active" : ""} aria-pressed={sev.includes(s) && !exploited} onClick={() => toggle(s)}>
                  {t(`security.vuln.${s}`)}
                </button>
              ))}
            </div>
            <input type="search" placeholder={t("security.firmware.search")} defaultValue={text} onKeyDown={(e) => e.key === "Enter" && setText((e.target as HTMLInputElement).value)} onBlur={(e) => setText(e.target.value)} />
          </div>
        </div>
        {vulns.error && <div className="banner-error">{errorText(vulns.error)}</div>}
        {vulns.data && vulns.data.vulnerabilities.length === 0 ? (
          <Empty>{exploited ? t("security.intel.noneExploited") : t("security.firmware.noVulns")}</Empty>
        ) : (
          vulns.data && (
            <>
              <p className="muted small">{t("security.firmware.vulnsShown", { shown: vulns.data.vulnerabilities.length, total: vulns.data.total })}</p>
              <VulnTable vulns={vulns.data.vulnerabilities} withDevice />
            </>
          )
        )}
        <p className="muted small">{t("security.firmware.source")}</p>
      </div>
    </section>
  );
}

/** Device page: what the device runs, firmware changes and the vulnerabilities found for it. */
export function HostFirmwareCard({ hostId }: { hostId: number }) {
  const { t, i18n } = useTranslation();
  const fetchFirmware = useCallback(() => api.hostFirmware(hostId), [hostId]);
  const res = usePoll(fetchFirmware, 300_000);
  const d = res.data;
  if (!d || d.items.length === 0) return null;
  return (
    <section className="card section">
      <h2>{t("security.firmware.hostTitle")}</h2>
      <MatchingNote s={d.status} />
      <ItemTable items={d.items} />
      {d.vulnerabilities.length > 0 && (
        <div className="subsection">
          <h3>{t("security.firmware.vulns")}</h3>
          <VulnTable vulns={d.vulnerabilities} />
          <p className="muted small">{t("security.firmware.source")}</p>
        </div>
      )}
      {d.history.length > 0 && (
        <div className="subsection">
          <h3>{t("security.firmware.history")}</h3>
          <ul className="small">
            {d.history.map((h, i) => (
              <li key={i}>
                {formatDateTime(i18n.resolvedLanguage, h.changedAt)}: {h.component && <span className="muted">{h.component} </span>}
                {h.previous} → {h.version}
              </li>
            ))}
          </ul>
        </div>
      )}
      <p className="small">
        <a href="#/security">{t("security.firmware.allFindings")}</a>
      </p>
    </section>
  );
}
