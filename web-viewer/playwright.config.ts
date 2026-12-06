import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./test",
  testMatch: /.*\.e2e\.spec\.ts$/,
  fullyParallel: false,
  retries: 0,
  timeout: 30_000,
  use: {
    headless: true,
  },
});
