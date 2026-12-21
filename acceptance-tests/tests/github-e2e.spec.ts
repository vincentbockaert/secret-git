import { chromium, expect, test } from '@playwright/test';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  type AcceptanceRunContext,
  runLiveGitAcceptanceWorkflow,
} from '../helpers/git-workflow';

const EXTENSION_DIST = path.resolve(process.cwd(), '..', 'browser-extension', 'dist');

let ctx: AcceptanceRunContext | null = null;

test.beforeAll(async () => {
  if (
    !fs.existsSync(path.join(EXTENSION_DIST, 'manifest.json')) ||
    !fs.existsSync(path.join(EXTENSION_DIST, 'pkg', 'secret_git_wasm_bg.wasm'))
  ) {
    throw new Error(
      `MV3 extension (with WASM) not built at ${EXTENSION_DIST}. Run \`cd browser-extension && npm run build:wasm && npm run build\` first.`,
    );
  }
  ctx = await runLiveGitAcceptanceWorkflow();
});

test.afterAll(async () => {
  if (ctx) {
    await ctx.cleanup();
  }
});

test('real GitHub file view and PR diff E2EE decryption with MV3 extension', async ({}, testInfo) => {
  if (!ctx) throw new Error('Acceptance context failed to initialize');

  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sgit-pw-profile-'));
  const videoDir = path.join(testInfo.outputDir, 'videos');
  fs.mkdirSync(videoDir, { recursive: true });

  const headed = process.env.HEADED === '1';
  const browserContext = await chromium.launchPersistentContext(userDataDir, {
    channel: 'chromium',
    headless: !headed,
    viewport: { width: 1366, height: 900 },
    recordVideo: { dir: videoDir, size: { width: 1366, height: 900 } },
    args: [
      `--disable-extensions-except=${EXTENSION_DIST}`,
      `--load-extension=${EXTENSION_DIST}`,
    ],
  });

  const page = browserContext.pages()[0] ?? (await browserContext.newPage());
  const blobUrl = `https://github.com/${ctx.repoSlug}/blob/${ctx.branchName}/${ctx.fixtureFilePath}`;
  const prFilesUrl = `https://github.com/${ctx.repoSlug}/pull/${ctx.prNumber}/files`;

  try {
    // 1. Discover loaded MV3 extension ID from its service worker
    let [sw] = browserContext.serviceWorkers();
    if (!sw) {
      sw = await browserContext.waitForEvent('serviceworker', { timeout: 20_000 });
    }
    const extensionId = new URL(sw.url()).host;

    // 2. Locked state: visit live GitHub file view — plaintext MUST NOT appear
    await page.goto(blobUrl, { waitUntil: 'domcontentloaded' });
    await page.waitForTimeout(2000);
    await expect(page.locator('.sgit-panel')).toHaveCount(0);
    await expect(page.locator('body')).not.toContainText(ctx.uniqueMarker);
    await testInfo.attach('01-locked-file.png', {
      body: await page.screenshot({ fullPage: true }),
      contentType: 'image/png',
    });

    // 3. Open extension popup, import test identity.json, and unlock
    const popupPage = await browserContext.newPage();
    await popupPage.goto(`chrome-extension://${extensionId}/popup.html`);
    await popupPage.setInputFiles('#id-file', ctx.identityPath);
    await expect(popupPage.locator('#message')).toContainText('imported');
    await popupPage.fill('#passphrase', ctx.passphrase);
    await popupPage.click('#unlock-btn');
    await expect(popupPage.locator('#badge')).toHaveText('UNLOCKED', { timeout: 30_000 });
    await testInfo.attach('02-popup-unlocked.png', {
      body: await popupPage.screenshot(),
      contentType: 'image/png',
    });
    await popupPage.close();

    // 4. Reload GitHub file view — decrypted .sgit-panel MUST appear with plaintext marker
    await page.bringToFront();
    await page.reload({ waitUntil: 'domcontentloaded' });
    const filePanel = page.locator('[data-sgit-mounted="file"] .sgit-panel');
    await expect(filePanel).toBeVisible({ timeout: 30_000 });
    await expect(filePanel).toContainText(ctx.uniqueMarker);
    await testInfo.attach('03-decrypted-file.png', {
      body: await page.screenshot({ fullPage: true }),
      contentType: 'image/png',
    });

    // 5. Navigate to live GitHub PR /files — decrypted unified diff table MUST render +added lines
    await page.goto(prFilesUrl, { waitUntil: 'domcontentloaded' });
    const diffTable = page.locator('.sgit-diff-table').first();
    await expect(diffTable).toBeVisible({ timeout: 30_000 });
    await expect(diffTable).toContainText(ctx.uniqueMarker);
    await testInfo.attach('04-decrypted-pr-diff.png', {
      body: await page.screenshot({ fullPage: true }),
      contentType: 'image/png',
    });

    // 6. Lock extension via popup, reload file page — plaintext MUST disappear
    const lockPopup = await browserContext.newPage();
    await lockPopup.goto(`chrome-extension://${extensionId}/popup.html`);
    await lockPopup.click('#lock-btn');
    await expect(lockPopup.locator('#badge')).toHaveText('LOCKED');
    await lockPopup.close();

    await page.goto(blobUrl, { waitUntil: 'domcontentloaded' });
    await page.waitForTimeout(2000);
    await expect(page.locator('.sgit-panel')).toHaveCount(0);
    await expect(page.locator('body')).not.toContainText(ctx.uniqueMarker);
    await testInfo.attach('05-relocked-file.png', {
      body: await page.screenshot({ fullPage: true }),
      contentType: 'image/png',
    });
  } finally {
    const video = page.video();
    await browserContext.close();
    if (video) {
      const videoPath = await video.path();
      if (fs.existsSync(videoPath)) {
        await testInfo.attach('acceptance-run-video.webm', {
          path: videoPath,
          contentType: 'video/webm',
        });
      }
    }
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
});
