// SPDX-License-Identifier: AGPL-3.0-only
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// In development the API runs separately (docker compose or `go run`).
export default defineConfig({
  // relative asset URLs: the same build works at the root of a host and under a path prefix
  base: "./",
  plugins: [react()],
  build: {
    rolldownOptions: {
      output: {
        // Libraries in their own chunks: they change less often than the app, so browsers keep them cached
        // across updates. Pages are split by their dynamic imports (src/lazy.tsx).
        codeSplitting: {
          groups: [
            { name: "react", test: /[\\/]node_modules[\\/](react|react-dom|scheduler)[\\/]/, priority: 20 },
            { name: "i18n", test: /[\\/]node_modules[\\/](i18next|i18next-browser-languagedetector|react-i18next|void-elements|html-parse-stringify)[\\/]/, priority: 20 },
            { name: "uplot", test: /[\\/]node_modules[\\/]uplot[\\/]/, priority: 20 },
          ],
        },
      },
    },
  },
  server: {
    proxy: {
      "/api": process.env.IRONWATCH_API ?? "http://localhost:8080",
    },
  },
});
