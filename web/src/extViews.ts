// SPDX-License-Identifier: AGPL-3.0-only
// What enabled extension packages add to the UI (dashboards, alert rule names), loaded once and shared.
import { useEffect, useState } from "react";
import { api, tr, type ExtensionViews } from "./api";

let cache: ExtensionViews = { extensions: [], ruleNames: {} };
let loaded: Promise<void> | undefined;
const listeners = new Set<() => void>();

/** Reloads the views, e.g. after installing or disabling a package. */
export function reloadExtensionViews(): Promise<void> {
  loaded = api.extensionViews().then(
    (v) => {
      cache = v;
      listeners.forEach((l) => l());
    },
    () => undefined,
  );
  return loaded;
}

export function useExtensionViews(): ExtensionViews {
  const [views, setViews] = useState(cache);
  useEffect(() => {
    const l = () => setViews(cache);
    listeners.add(l);
    if (!loaded) void reloadExtensionViews();
    else setViews(cache);
    return () => void listeners.delete(l);
  }, []);
  return views;
}

/** Name of an extension alert rule ("ext.<id>.<alert>") in the given language. */
export function extensionRuleName(kind: string, lang: string | undefined): string | undefined {
  const t = cache.ruleNames[kind];
  return t ? tr(t, lang) : undefined;
}
