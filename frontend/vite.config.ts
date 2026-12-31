import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// CSP: script-src 'self'; style-src 'self'. No inline scripts are emitted:
// the modulepreload polyfill (an inline-able helper) is disabled and no
// source maps are shipped.
export default defineConfig({
  plugins: [react()],
  base: "/",
  build: {
    outDir: "dist",
    assetsDir: "assets",
    sourcemap: false,
    modulePreload: { polyfill: false },
    assetsInlineLimit: 0,
    cssCodeSplit: true,
  },
  server: {
    port: 5173,
    proxy: { "/api": "http://localhost:8080" },
  },
});
