import path from "node:path";
import { defineConfig } from "vitest/config";

// Browser specs in e2e/ belong to Playwright.
export default defineConfig({
  test: { include: ["src/**/*.test.ts"] },
  resolve: { alias: { "@": path.join(import.meta.dirname, "src") } },
});
