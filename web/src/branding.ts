// SPDX-License-Identifier: AGPL-3.0-only
import { createContext, useContext } from "react";
import type { Branding } from "./api";
import { url } from "./base";

// Used when the API is unreachable, so the error page still renders.
export const FALLBACK_BRANDING: Branding = {
  productName: "Ironwatch",
  companyName: "",
  logoUrl: "/branding/logo.svg",
  faviconUrl: "/branding/favicon.svg",
  colors: { primary: "#2563eb", accent: "#0d9488" },
  defaultLocale: "de",
};

type BrandingCtx = { branding: Branding; setBranding: (b: Branding) => void };

export const BrandingContext = createContext<BrandingCtx>({ branding: FALLBACK_BRANDING, setBranding: () => {} });
export const useBranding = () => useContext(BrandingContext).branding;
export const useSetBranding = () => useContext(BrandingContext).setBranding;

/** Applies the white-label profile to the document (colors, title, favicon). */
export function applyBranding(b: Branding) {
  const root = document.documentElement.style;
  root.setProperty("--brand-primary", b.colors.primary);
  root.setProperty("--brand-accent", b.colors.accent);
  document.title = b.productName;
  const icon = document.querySelector<HTMLLinkElement>("link[rel='icon']");
  if (icon) icon.href = url(b.faviconUrl);
}
