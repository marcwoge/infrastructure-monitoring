// SPDX-License-Identifier: AGPL-3.0-only
// Code splitting: pages are loaded on first use (React.lazy). After an update the old index.html may still be open
// and reference chunks that no longer exist; the page then reloads once to pick up the new build.
import { Component, lazy, Suspense, type ComponentType, type ReactNode } from "react";
import { useTranslation } from "react-i18next";

const RELOAD_KEY = "ironwatch.chunkReload";
// a second failure within this time is not cured by reloading again (e.g. the server is unreachable)
const RELOAD_WINDOW_MS = 30_000;

/**
 * Reloads the page once when a chunk could not be loaded. Returns false if a reload was already tried
 * recently: the caller then shows the error instead of reloading in a loop.
 */
export function reloadAfterChunkError(): boolean {
  let last = 0;
  try {
    last = Number(sessionStorage.getItem(RELOAD_KEY)) || 0;
  } catch {
    // storage blocked: reloading once without the guard could loop, so show the error
    return false;
  }
  if (Date.now() - last < RELOAD_WINDOW_MS) return false;
  try {
    sessionStorage.setItem(RELOAD_KEY, String(Date.now()));
  } catch {
    return false;
  }
  window.location.reload();
  return true;
}

// Vite's preload helper (CSS and shared chunks of a lazy page) reports failures through this event.
window.addEventListener("vite:preloadError", (e) => {
  if (reloadAfterChunkError()) e.preventDefault();
});

/** React.lazy for a named export, with one reload when the chunk is missing after an update. */
export function lazyPage<M, K extends keyof M>(load: () => Promise<M>, name: K) {
  return lazy(async () => {
    try {
      const m = await load();
      // Vite's preload helper resolves to undefined when the vite:preloadError handler took over (reload)
      if (m === undefined) await new Promise(() => {});
      return { default: m[name] as unknown as ComponentType<object> };
    } catch (e) {
      // keep the suspense fallback while the page reloads
      if (reloadAfterChunkError()) await new Promise(() => {});
      throw e;
    }
  }) as unknown as M[K];
}

/** The same loading indicator for every lazily loaded part of the UI. */
export function PageFallback() {
  const { t } = useTranslation();
  return (
    <div className="page-loading muted" role="status" aria-live="polite">
      <span className="page-loading-spinner" aria-hidden="true" />
      {t("common.loading")}
    </div>
  );
}

function LoadError() {
  const { t } = useTranslation();
  return (
    <section className="card narrow" role="alert">
      <p>{t("app.loadFailed")}</p>
      <button type="button" className="btn btn-primary" onClick={() => window.location.reload()}>
        {t("app.reload")}
      </button>
    </section>
  );
}

class LoadErrorBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() {
    return { failed: true };
  }
  render() {
    return this.state.failed ? <LoadError /> : this.props.children;
  }
}

/** Suspense with the common fallback and an error message if a page cannot be loaded (keyed by the caller per route). */
export function PageBoundary({ children }: { children: ReactNode }) {
  return (
    <LoadErrorBoundary>
      <Suspense fallback={<PageFallback />}>{children}</Suspense>
    </LoadErrorBoundary>
  );
}
