// SPDX-License-Identifier: AGPL-3.0-only
import { useCallback, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, type UnknownSender } from "../api";
import { safeLocale } from "../locale";
import { usePoll } from "../usePoll";
import { ErrorBanner, useErrorText } from "../ui";
import { Empty } from "./widgets";

const SENDER_RANGES = ["24h", "7d", "30d"] as const;
type SenderRange = (typeof SENDER_RANGES)[number];

/** Pre-filled values of the device form for a sender. */
export type DeviceDraft = { name: string; address: string; collector: string; tenant: string };

/** A valid device name from the sender's host name (A-Z a-z 0-9 . _ -, at most 63 characters). */
export function deviceName(s: Pick<UnknownSender, "host" | "sourceIp">): string {
  const fromHost = (s.host ?? "")
    .replace(/[^A-Za-z0-9._-]+/g, "-")
    .replace(/^[^A-Za-z0-9]+/, "")
    .slice(0, 63);
  return fromHost || "dev-" + s.sourceIp.replace(/[^A-Za-z0-9]+/g, "-").slice(0, 59);
}

export function deviceDraft(s: UnknownSender): DeviceDraft {
  return { name: deviceName(s), address: s.sourceIp, collector: s.collectorUnknown ? "" : s.collector, tenant: s.tenant };
}

/** Link to the device form in the settings, pre-filled with the sender. */
export function addDeviceHref(s: UnknownSender): string {
  const d = deviceDraft(s);
  return "#/settings/devices?" + new URLSearchParams({ add: "1", name: d.name, address: d.address, collector: d.collector, tenant: d.tenant }).toString();
}

/** Logs of one sender. */
function logsHref(s: UnknownSender, range: SenderRange): string {
  const p = new URLSearchParams({ source: "syslog", range, q: `source_ip:"${s.sourceIp}"` });
  if (s.tenant) p.set("tenant", s.tenant);
  return "#/logs?" + p.toString();
}

/**
 * Syslog senders without device. The server returns only senders of the user's tenants (unassigned ones
 * only to unrestricted users). With onAdd or addLinks admins can turn a sender into a device.
 */
export function UnknownSenders({ onAdd, addLinks }: { onAdd?: (d: DeviceDraft) => void; addLinks?: boolean }) {
  const { t, i18n } = useTranslation();
  const errorText = useErrorText();
  const [range, setRange] = useState<SenderRange>("7d");
  const fetch = useCallback(() => api.unknownSenders(range), [range]);
  const poll = usePoll(fetch, 60_000);
  const senders = poll.data?.senders;
  const fmt = (iso: string) => (iso ? new Date(iso).toLocaleString(safeLocale(i18n.language)) : "–");
  const collectorName = (s: UnknownSender) =>
    s.collectorUnknown ? t("unknownSenders.siteCollector") : s.collector || t("settings.devices.central");

  return (
    <>
      <div className="row">
        <div className="segmented" role="group" aria-label={t("range.label")}>
          {SENDER_RANGES.map((r) => (
            <button key={r} type="button" className={r === range ? "active" : ""} aria-pressed={r === range} onClick={() => setRange(r)}>
              {t(`range.${r}`)}
            </button>
          ))}
        </div>
      </div>
      {poll.error && <ErrorBanner text={errorText(poll.error)} />}
      {senders && senders.length === 0 && <Empty>{t("unknownSenders.empty")}</Empty>}
      {senders && senders.length > 0 && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{t("unknownSenders.sender")}</th>
                <th>{t("unknownSenders.hostname")}</th>
                <th>{t("settings.devices.collector")}</th>
                <th>{t("hosts.col.tenant")}</th>
                <th>{t("unknownSenders.firstSeen")}</th>
                <th>{t("unknownSenders.lastSeen")}</th>
                <th className="num">{t("unknownSenders.messages")}</th>
                <th>{t("unknownSenders.sample")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {senders.map((s) => (
                <tr key={`${s.collector}|${s.collectorUnknown ? "?" : ""}|${s.tenant}|${s.sourceIp}`}>
                  <td className="num strong">{s.sourceIp}</td>
                  <td className="small">{s.host || "–"}</td>
                  <td className="small">{collectorName(s)}</td>
                  <td>{s.tenant || <span className="muted">{t("unknownSenders.noTenant")}</span>}</td>
                  <td className="small">{fmt(s.firstSeen)}</td>
                  <td className="small">{fmt(s.lastSeen)}</td>
                  <td className="num">{s.messages.toLocaleString(safeLocale(i18n.language))}</td>
                  <td className="small wrap">{s.sample}</td>
                  <td className="actions">
                    <a className="btn btn-small" href={logsHref(s, range)}>
                      {t("unknownSenders.showLogs")}
                    </a>
                    {onAdd && (
                      <button type="button" className="btn btn-small" onClick={() => onAdd(deviceDraft(s))}>
                        {t("unknownSenders.addDevice")}
                      </button>
                    )}
                    {!onAdd && addLinks && (
                      <a className="btn btn-small" href={addDeviceHref(s)}>
                        {t("unknownSenders.addDevice")}
                      </a>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {poll.data?.truncated && <p className="muted small">{t("unknownSenders.truncated")}</p>}
    </>
  );
}
