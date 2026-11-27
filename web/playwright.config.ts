import { defineConfig } from "@playwright/test";

const useSystemChrome = process.platform === "win32" && !process.env.CI;

export default defineConfig({
  testDir: "./tests/e2e",
  timeout: 30000,
  retries: process.env.CI ? 1 : 0,
  use: {
    baseURL: process.env.E2E_BASE_URL || "http://127.0.0.1:3099",
    ...(useSystemChrome ? { channel: "chrome" } : {}),
    headless: true,
  },
  webServer: process.env.E2E_BASE_URL
    ? undefined
    : {
        command: "npx next start -H 127.0.0.1 -p 3099",
        url: "http://127.0.0.1:3099/api/health",
        reuseExistingServer: false,
        timeout: 60000,
      },
});
