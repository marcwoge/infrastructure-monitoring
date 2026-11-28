// SPDX-License-Identifier: AGPL-3.0-only
import i18n from "i18next";
import LanguageDetector from "i18next-browser-languagedetector";
import type { BackendModule } from "i18next";
import { initReactI18next } from "react-i18next";
import { reloadAfterChunkError } from "./lazy";

export const LANGUAGES = [
  { code: "de", label: "Deutsch" },
  { code: "en", label: "English" },
] as const;

// Translations are separate chunks: only the active language (and the platform default) is downloaded.
const catalogs = import.meta.glob<Record<string, unknown>>("./locales/*.json", { import: "default" });

const localeBackend: BackendModule = {
  type: "backend",
  init() {},
  read(lng, _ns, callback) {
    const load = catalogs[`./locales/${lng}.json`];
    // regional variants ("de-AT") have no catalog of their own and fall back to the language
    if (!load) return callback(null, {});
    load().then(
      // undefined: the chunk is missing and the page is already reloading (vite:preloadError, src/lazy.tsx)
      (data) => data !== undefined && callback(null, data),
      (err: unknown) => {
        // a new version was deployed since this page was loaded: its chunks are gone
        if (!reloadAfterChunkError()) callback(err as Error, false);
      },
    );
  },
};

// The platform default (from the branding profile) applies when the browser
// language is unsupported and the user has not picked a language yet.
export function initI18n(defaultLocale: string) {
  return i18n
    .use(localeBackend)
    .use(LanguageDetector)
    .use(initReactI18next)
    .init({
      supportedLngs: LANGUAGES.map((l) => l.code),
      nonExplicitSupportedLngs: true,
      load: "languageOnly",
      fallbackLng: defaultLocale,
      interpolation: { escapeValue: false },
      detection: {
        order: ["localStorage", "navigator"],
        lookupLocalStorage: "ironwatch.lang",
        caches: ["localStorage"],
      },
    });
}

export default i18n;
