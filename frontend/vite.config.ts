import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

// The UI is served by the Spring Boot API from the same origin under CSP "default-src 'self'":
// nothing may be inlined into index.html (no data: URIs, no inline module-preload polyfill).
export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: {
    outDir: "dist",
    assetsInlineLimit: 0,
    modulePreload: { polyfill: false },
    sourcemap: false,
  },
  test: {
    environment: "jsdom",
    globals: true,
    // The image build runs these next to the Java tests, on machines of any speed: a slow one must not look like a fault.
    setupFiles: "./src/test-setup.ts",
    testTimeout: 20_000,
  },
});
