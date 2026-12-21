import { chromium, expect, firefox, test } from '@playwright/test';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { evalInFirefoxExtension, installFirefoxTemporaryAddon } from '../helpers/firefox-rdp';
import {
  type AcceptanceRunContext,
  runLiveGitAcceptanceWorkflow,
} from '../helpers/git-workflow';

async function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      srv.close(() => resolve(port));
    });
    srv.on('error', reject);
  });
}

const EXTENSION_DIST_CHROME = path.resolve(process.cwd(), '..', 'browser-extension', 'dist');
const EXTENSION_DIST_FIREFOX = path.resolve(process.cwd(), '..', 'browser-extension', 'dist-firefox');
const FIREFOX_ADDON_ID = 'secret-git@vincentbockaert.github.io';
const FIREFOX_EXT_UUID = '11111111-2222-3333-4444-555555555555';

let ctx: AcceptanceRunContext | null = null;

test.beforeAll(async () => {
  for (const dir of [EXTENSION_DIST_CHROME, EXTENSION_DIST_FIREFOX]) {
    if (
      !fs.existsSync(path.join(dir, 'manifest.json')) ||
      !fs.existsSync(path.join(dir, 'pkg', 'secret_git_wasm_bg.wasm'))
    ) {
      throw new Error(
        `MV3 extension (with WASM) not built at ${dir}. Run \`cd browser-extension && npm run build:wasm && npm run build\` first.`,
      );
    }
  }
  ctx = await runLiveGitAcceptanceWorkflow();
});

test.afterAll(async () => {
  if (ctx) {
    await ctx.cleanup();
  }
});

test('Chromium: real GitHub file view and PR diff E2EE decryption with MV3 extension', async ({}, testInfo) => {
  if (!ctx) throw new Error('Acceptance context failed to initialize');

  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sgit-pw-chrome-'));
  const videoDir = path.join(testInfo.outputDir, 'videos');
  fs.mkdirSync(videoDir, { recursive: true });

  const headed = process.env.HEADED === '1';
  const browserContext = await chromium.launchPersistentContext(userDataDir, {
    channel: 'chromium',
    headless: !headed,
    viewport: { width: 1366, height: 900 },
    recordVideo: { dir: videoDir, size: { width: 1366, height: 900 } },
    args: [
      `--disable-extensions-except=${EXTENSION_DIST_CHROME}`,
      `--load-extension=${EXTENSION_DIST_CHROME}`,
    ],
  });

  const page = browserContext.pages()[0] ?? (await browserContext.newPage());
  const blobUrl = `https://github.com/${ctx.repoSlug}/blob/${ctx.branchName}/${ctx.fixtureFilePath}`;
  const prFilesUrl = `https://github.com/${ctx.repoSlug}/pull/${ctx.prNumber}/files`;

  try {
    let [sw] = browserContext.serviceWorkers();
    if (!sw) {
      sw = await browserContext.waitForEvent('serviceworker', { timeout: 20_000 });
    }
    const extensionId = new URL(sw.url()).host;

    // 1. Locked state
    await page.goto(blobUrl, { waitUntil: 'domcontentloaded' });
    await page.waitForTimeout(2000);
    await expect(page.locator('.sgit-panel')).toHaveCount(0);
    await expect(page.locator('body')).not.toContainText(ctx.uniqueMarker);
    await testInfo.attach('chrome-01-locked-file.png', {
      body: await page.screenshot({ fullPage: true }),
      contentType: 'image/png',
    });

    // 2. Unlock via popup
    const popupPage = await browserContext.newPage();
    await popupPage.goto(`chrome-extension://${extensionId}/popup.html`);
    await popupPage.setInputFiles('#id-file', ctx.identityPath);
    await expect(popupPage.locator('#message')).toContainText('imported');
    await popupPage.fill('#passphrase', ctx.passphrase);
    await popupPage.click('#unlock-btn');
    await expect(popupPage.locator('#badge')).toHaveText('UNLOCKED', { timeout: 30_000 });
    await testInfo.attach('chrome-02-popup-unlocked.png', {
      body: await popupPage.screenshot(),
      contentType: 'image/png',
    });
    await popupPage.close();

    // 3. Decrypted file view
    await page.bringToFront();
    await page.reload({ waitUntil: 'domcontentloaded' });
    const filePanel = page.locator('[data-sgit-mounted="file"] .sgit-panel');
    await expect(filePanel).toBeVisible({ timeout: 30_000 });
    await expect(filePanel).toContainText(ctx.uniqueMarker);
    await testInfo.attach('chrome-03-decrypted-file.png', {
      body: await page.screenshot({ fullPage: true }),
      contentType: 'image/png',
    });

    // 4. Decrypted PR diff view
    await page.goto(prFilesUrl, { waitUntil: 'domcontentloaded' });
    const diffTable = page.locator('.sgit-diff-table').first();
    await expect(diffTable).toBeVisible({ timeout: 30_000 });
    await expect(diffTable).toContainText(ctx.uniqueMarker);
    await testInfo.attach('chrome-04-decrypted-pr-diff.png', {
      body: await page.screenshot({ fullPage: true }),
      contentType: 'image/png',
    });

    // 5. Lock & verify plaintext vanishes
    const lockPopup = await browserContext.newPage();
    await lockPopup.goto(`chrome-extension://${extensionId}/popup.html`);
    await lockPopup.click('#lock-btn');
    await expect(lockPopup.locator('#badge')).toHaveText('LOCKED');
    await lockPopup.close();

    await page.goto(blobUrl, { waitUntil: 'domcontentloaded' });
    await page.waitForTimeout(2000);
    await expect(page.locator('.sgit-panel')).toHaveCount(0);
    await expect(page.locator('body')).not.toContainText(ctx.uniqueMarker);
    await testInfo.attach('chrome-05-relocked-file.png', {
      body: await page.screenshot({ fullPage: true }),
      contentType: 'image/png',
    });
  } finally {
    const video = page.video();
    await browserContext.close();
    if (video) {
      const videoPath = await video.path();
      if (fs.existsSync(videoPath)) {
        await testInfo.attach('chrome-acceptance-video.webm', {
          path: videoPath,
          contentType: 'video/webm',
        });
      }
    }
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
});

test('Firefox: real GitHub file view and PR diff E2EE decryption with packaged .xpi', async ({}, testInfo) => {
  if (!ctx) throw new Error('Acceptance context failed to initialize');

  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sgit-pw-firefox-'));
  const extDir = path.join(userDataDir, 'extensions');
  const videoDir = path.join(testInfo.outputDir, 'videos-firefox');
  fs.mkdirSync(extDir, { recursive: true });
  fs.mkdirSync(videoDir, { recursive: true });

  // Package the exact Firefox .xpi and install it via Firefox RDP (same API as about:debugging)
  const xpiPath = path.join(userDataDir, 'secret-git-extension-firefox-mv3.xpi');
  execFileSync('zip', ['-qr', xpiPath, '.'], { cwd: EXTENSION_DIST_FIREFOX });

  // Pre-grant MV3 host_permissions in Firefox profile (Firefox MV3 treats host_permissions as optional by default)
  fs.writeFileSync(
    path.join(userDataDir, 'extension-preferences.json'),
    JSON.stringify({
      [FIREFOX_ADDON_ID]: {
        permissions: ['internal:privateBrowsingAllowed'],
        origins: ['https://github.com/*', 'https://raw.githubusercontent.com/*'],
      },
    }),
  );

  const rdpPort = await getFreePort();
  const headed = process.env.HEADED === '1';
  const browserContext = await firefox.launchPersistentContext(userDataDir, {
    headless: !headed,
    viewport: { width: 1366, height: 900 },
    recordVideo: { dir: videoDir, size: { width: 1366, height: 900 } },
    args: ['-start-debugger-server', String(rdpPort)],
    firefoxUserPrefs: {
      'devtools.debugger.remote-enabled': true,
      'devtools.debugger.prompt-connection': false,
      'devtools.chrome.enabled': true,
      'xpinstall.signatures.required': false,
      'extensions.webextensions.uuids': JSON.stringify({
        [FIREFOX_ADDON_ID]: FIREFOX_EXT_UUID,
      }),
    },
  });

  const installed = await installFirefoxTemporaryAddon(rdpPort, xpiPath);

  const page = browserContext.pages()[0] ?? (await browserContext.newPage());
  const blobUrl = `https://github.com/${ctx.repoSlug}/blob/${ctx.branchName}/${ctx.fixtureFilePath}`;
  const prFilesUrl = `https://github.com/${ctx.repoSlug}/pull/${ctx.prNumber}/files`;

  try {
    // 1. Locked state
    await page.goto(blobUrl, { waitUntil: 'domcontentloaded' });
    await page.waitForTimeout(2000);
    await expect(page.locator('.sgit-panel')).toHaveCount(0);
    await expect(page.locator('body')).not.toContainText(ctx.uniqueMarker);
    await testInfo.attach('firefox-01-locked-file.png', {
      body: await page.screenshot({ fullPage: true }),
      contentType: 'image/png',
    });

    // 2. Import identity & unlock via the Firefox .xpi's live background page (WASM + session memory)
    const identityJson = fs.readFileSync(ctx.identityPath, 'utf-8');
    const unlockOut = await evalInFirefoxExtension(
      rdpPort,
      installed.id,
      `(async () => {
        try {
          const dispatch = globalThis.__sgitHandleMessage;
          if (!dispatch) {
            const bg = typeof browser !== 'undefined' && browser.runtime?.getBackgroundPage ? await browser.runtime.getBackgroundPage().catch(e => 'bgErr:' + e) : 'no-getBg';
            const status = typeof browser !== 'undefined' && browser.runtime?.sendMessage ? await browser.runtime.sendMessage({ type: 'GET_STATUS' }).catch(e => 'msgErr:' + e) : 'no-sendMsg';
            return 'ERR:url=' + location.href + ' bg=' + (bg && bg.location ? bg.location.href : String(bg)) + ' status=' + JSON.stringify(status);
          }
          const s = await dispatch({ type: 'SAVE_IDENTITY', encryptedIdentityJson: ${JSON.stringify(identityJson)} });
          if (!s.ok) return 'ERR:SAVE:' + s.error;
          const u = await dispatch({ type: 'UNLOCK_IDENTITY', passphrase: ${JSON.stringify(ctx.passphrase)} });
          if (!u.ok) return 'ERR:UNLOCK:' + u.error;
          return JSON.stringify(u.data);
        } catch (e) {
          return 'ERR:' + (e && e.message ? e.message : String(e));
        }
      })()`,
    );
    expect(String(unlockOut)).toContain('fingerprint');

    // 3. Decrypted file view in Firefox
    await page.reload({ waitUntil: 'domcontentloaded' });
    const filePanel = page.locator('[data-sgit-mounted="file"] .sgit-panel');
    await expect(filePanel).toBeVisible({ timeout: 30_000 });
    await expect(filePanel).toContainText(ctx.uniqueMarker);
    await testInfo.attach('firefox-02-decrypted-file.png', {
      body: await page.screenshot({ fullPage: true }),
      contentType: 'image/png',
    });

    // 4. Decrypted PR diff view in Firefox
    await page.goto(prFilesUrl, { waitUntil: 'domcontentloaded' });
    const diffTable = page.locator('.sgit-diff-table').first();
    await expect(diffTable).toBeVisible({ timeout: 30_000 });
    await expect(diffTable).toContainText(ctx.uniqueMarker);
    await testInfo.attach('firefox-03-decrypted-pr-diff.png', {
      body: await page.screenshot({ fullPage: true }),
      contentType: 'image/png',
    });

    // 5. Lock & verify plaintext vanishes
    await evalInFirefoxExtension(
      rdpPort,
      installed.id,
      `(async () => {
        const r = await globalThis.__sgitHandleMessage({ type: 'LOCK' });
        if (!r.ok) throw new Error(r.error);
        return true;
      })()`,
    );

    await page.goto(blobUrl, { waitUntil: 'domcontentloaded' });
    await page.waitForTimeout(2000);
    await expect(page.locator('.sgit-panel')).toHaveCount(0);
    await expect(page.locator('body')).not.toContainText(ctx.uniqueMarker);
    await testInfo.attach('firefox-04-relocked-file.png', {
      body: await page.screenshot({ fullPage: true }),
      contentType: 'image/png',
    });
  } finally {
    const video = page.video();
    await browserContext.close();
    if (video) {
      const videoPath = await video.path();
      if (fs.existsSync(videoPath)) {
        await testInfo.attach('firefox-acceptance-video.webm', {
          path: videoPath,
          contentType: 'video/webm',
        });
      }
    }
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
});
