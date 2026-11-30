// SPDX-License-Identifier: AGPL-3.0-only
// Ironwatch can run under a path prefix behind a reverse proxy (e.g. https://example.com/ironwatch/).
// The UI uses hash routing, so the page itself always sits at "<prefix>/": everything the server
// addresses as "/api/…", "/install/…" or "/branding/…" lives below that prefix.

/** Public status pages are served at "<prefix>/status/<slug>" (see statusSlug). */
const STATUS_PATH = /^(.*)\/status\/([A-Za-z0-9_-]+)\/?$/;

/** Path prefix of this instance without trailing slash: "/ironwatch", or "" at the root of a host. */
export const BASE = STATUS_PATH.exec(window.location.pathname)?.[1] ?? window.location.pathname.replace(/\/[^/]*$/, "");

/** Slug of the public status page this page shows, or undefined for the web UI. */
export const statusSlug = (): string | undefined => STATUS_PATH.exec(window.location.pathname)?.[2];

/** Maps a server path ("/api/…") to the path under BASE; other URLs are returned unchanged. */
export const url = (p: string) => (p.startsWith("/") && !p.startsWith("//") ? BASE + p : p);

/** Public address of this instance as the browser reaches it, e.g. "https://example.com/ironwatch". */
export const publicURL = () => window.location.origin + BASE;

/** DNS names that only resolve inside a network (same list as the installers, backend/internal/installer). */
const privateSuffixes = [".local", ".lan", ".internal", ".intranet", ".home.arpa", ".localhost", ".localdomain", ".corp", ".home"];

/** Private, loopback, link-local or shared (CGNAT) IPv4 address. */
function privateIPv4(h: string): boolean | undefined {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  if (!m) return undefined;
  const [a, b] = [Number(m[1]), Number(m[2])];
  return a === 10 || a === 127 || a === 0 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127);
}

/**
 * Whether the address uses plain http:// on an address that is not obviously private: installers, agent tokens
 * and the watchdog configuration then travel unencrypted. Names are not resolved (same rule as the installers).
 */
export function plainHTTPPublic(address: string): boolean {
  let u: URL;
  try {
    u = new URL(address);
  } catch {
    return false;
  }
  if (u.protocol !== "http:") return false;
  let h = u.hostname.toLowerCase().replace(/\.$/, "");
  if (h.startsWith("[")) {
    h = h.slice(1, -1);
    return !(h === "::1" || h === "::" || /^f[cd]/.test(h) || /^fe[89ab]/.test(h));
  }
  const v4 = privateIPv4(h);
  if (v4 !== undefined) return !v4;
  if (h === "localhost" || !h.includes(".")) return false;
  return !privateSuffixes.some((s) => h.endsWith(s));
}
