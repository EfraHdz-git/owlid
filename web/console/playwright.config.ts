import { defineConfig } from "@playwright/test";

// Browser regression tests against a real throwaway hub (e2e/hub.ts).
export default defineConfig({
  testDir: "e2e",
  globalSetup: "./e2e/hub.ts",
  timeout: 120_000,
  retries: process.env.CI ? 1 : 0,
  workers: 1,
  reporter: process.env.CI ? "github" : "list",
  use: { browserName: "chromium", headless: true, viewport: { width: 1400, height: 900 }, trace: "retain-on-failure" },
});
