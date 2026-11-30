// SPDX-License-Identifier: AGPL-3.0-only
import "./locale"; // first: replaces browser locale tags Intl rejects before uPlot and i18next read them
import { StrictMode, Suspense, useState } from "react";
import { createRoot } from "react-dom/client";
import { api, type Branding } from "./api";
import App from "./App";
import { statusSlug } from "./base";
import { applyBranding, BrandingContext, FALLBACK_BRANDING } from "./branding";
import { initI18n } from "./i18n";
import { lazyPage, PageFallback } from "./lazy";
import "./styles.css";

const PublicStatusPage = lazyPage(() => import("./pages/PublicStatus"), "PublicStatusPage");

function Root({ initial }: { initial: Branding }) {
  const [branding, setBrandingState] = useState(initial);
  const setBranding = (b: Branding) => {
    applyBranding(b);
    setBrandingState(b);
  };
  return (
    <BrandingContext.Provider value={{ branding, setBranding }}>
      {/* translations of another language are loaded when it is picked */}
      <Suspense fallback={<PageFallback />}>
        <App />
      </Suspense>
    </BrandingContext.Provider>
  );
}

// Branding (incl. default language) must be known before the first render.
async function bootstrap() {
  const branding = await api.branding().catch(() => FALLBACK_BRANDING);
  applyBranding(branding);
  await initI18n(branding.defaultLocale);

  // a public status page: no login, nothing of the web UI
  const slug = statusSlug();
  createRoot(document.getElementById("root")!).render(
    <StrictMode>
      {slug ? (
        <Suspense fallback={<PageFallback />}>
          <PublicStatusPage slug={slug} />
        </Suspense>
      ) : (
        <Root initial={branding} />
      )}
    </StrictMode>,
  );
}

void bootstrap();
