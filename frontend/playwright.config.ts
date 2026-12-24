import { defineConfig } from '@playwright/test'

// Started by scripts/platform/test.ps1, which runs the application on a temporary database.
export default defineConfig({
  testDir: 'e2e',
  timeout: 45_000,
  workers: 1,
  use: {
    baseURL: process.env.E2E_URL ?? 'http://127.0.0.1:8765',
    viewport: { width: 1280, height: 900 },
    screenshot: 'only-on-failure',
  },
})
