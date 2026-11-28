// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useState } from "react";

/** Minimal hash router: routes look like "#/settings/users". */
export function useRoute(): string {
  const read = () => window.location.hash.replace(/^#/, "") || "/";
  const [route, setRoute] = useState(read);
  useEffect(() => {
    const onChange = () => setRoute(read());
    window.addEventListener("hashchange", onChange);
    return () => window.removeEventListener("hashchange", onChange);
  }, []);
  return route;
}

export const navigate = (path: string) => {
  window.location.hash = path;
};

/** Splits "/logs?host=a" into its path and query parameters. */
export function splitRoute(route: string): { path: string; params: URLSearchParams } {
  const i = route.indexOf("?");
  return i < 0 ? { path: route, params: new URLSearchParams() } : { path: route.slice(0, i), params: new URLSearchParams(route.slice(i + 1)) };
}
