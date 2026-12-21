import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: './tests',
  workers: 1,
  retries: 0,
  timeout: 120_000,
  expect: {
    timeout: 25_000,
  },
  reporter: [
    ['list'],
    ['html', { open: 'never', outputFolder: 'playwright-report' }],
  ],
  outputDir: 'test-results',
  use: {
    viewport: { width: 1366, height: 900 },
    screenshot: 'on',
    video: 'on',
    trace: 'on',
  },
});
