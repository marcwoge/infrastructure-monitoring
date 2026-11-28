// SPDX-License-Identifier: AGPL-3.0-only
// Locale tags for Intl. Browsers can report tags that Intl rejects with a RangeError (e.g. "en-US@posix" from a
// POSIX locale, "de_DE.UTF-8"); such a tag must never reach Intl.DateTimeFormat/NumberFormat or toLocaleString.

function valid(tag: string): boolean {
  try {
    Intl.getCanonicalLocales(tag);
    return true;
  } catch {
    return false;
  }
}

/** A tag Intl accepts: the tag itself, without POSIX suffixes ("en-US@posix" → "en-US"), its language ("en"), or
 * undefined (the runtime's default locale). */
export function safeLocale(tag: string | null | undefined): string | undefined {
  if (!tag) return undefined;
  const base = tag.split(/[@.]/)[0].replace(/_/g, "-");
  for (const c of [tag, base, base.split("-")[0]]) {
    if (c && valid(c)) return c;
  }
  return undefined;
}

/** uPlot formats numbers with navigator.language as soon as it is loaded: replace tags Intl rejects (runs on import
 * of this module, which therefore comes before uPlot and i18next). */
function sanitizeNavigatorLanguage() {
  try {
    if (typeof navigator === "undefined" || valid(navigator.language ?? "")) return;
    const language = safeLocale(navigator.language) ?? "en";
    const languages = (navigator.languages ?? []).map((l) => safeLocale(l)).filter((l): l is string => !!l);
    Object.defineProperty(navigator, "language", { configurable: true, get: () => language });
    Object.defineProperty(navigator, "languages", { configurable: true, get: () => (languages.length > 0 ? languages : [language]) });
  } catch {
    // read-only navigator: nothing to do
  }
}

sanitizeNavigatorLanguage();
