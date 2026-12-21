import * as esbuild from 'esbuild';
import fs from 'node:fs';
import path from 'node:path';

const distChrome = path.resolve('dist');
const distFirefox = path.resolve('dist-firefox');

for (const dir of [distChrome, distFirefox]) {
  fs.rmSync(dir, { recursive: true, force: true });
  fs.mkdirSync(dir, { recursive: true });
}

await esbuild.build({
  entryPoints: {
    background: 'src/background/service-worker.ts',
    content: 'src/content/index.ts',
    popup: 'src/popup/popup.ts',
  },
  outdir: distChrome,
  bundle: true,
  format: 'esm',
  target: 'es2022',
  sourcemap: false,
  external: ['./pkg/secret_git_wasm.js'],
});

const staticFiles = ['src/popup/popup.html', 'src/popup/popup.css', 'src/content/content.css'];
const baseManifest = JSON.parse(fs.readFileSync('manifest.json', 'utf-8'));

// Chrome MV3 manifest (service_worker, strip Firefox-only gecko block to avoid Chrome warnings)
const chromeManifest = { ...baseManifest };
delete chromeManifest.browser_specific_settings;
fs.writeFileSync(path.join(distChrome, 'manifest.json'), JSON.stringify(chromeManifest, null, 2) + '\n');

// Firefox MV2 non-persistent event page manifest:
// Automatically grants github.com / raw.githubusercontent.com host permissions on install
// (Firefox MV3 treats host_permissions as opt-in and blocks content_scripts until manually enabled).
const firefoxManifest = {
  manifest_version: 2,
  name: baseManifest.name,
  version: baseManifest.version,
  description: baseManifest.description,
  permissions: [...baseManifest.permissions, ...baseManifest.host_permissions],
  content_security_policy: "script-src 'self' 'wasm-unsafe-eval'; object-src 'self'",
  background: {
    page: 'background.html',
    persistent: true,
  },
  browser_action: baseManifest.action,
  content_scripts: baseManifest.content_scripts,
  web_accessible_resources: ['pkg/secret_git_wasm_bg.wasm'],
  browser_specific_settings: baseManifest.browser_specific_settings,
};
fs.writeFileSync(
  path.join(distFirefox, 'background.html'),
  '<!doctype html><meta charset="utf-8"><script type="module" src="background.js"></script>\n',
);
fs.writeFileSync(
  path.join(distFirefox, 'manifest.json'),
  JSON.stringify(firefoxManifest, null, 2) + '\n',
);

// Copy bundled JS & static assets to both targets
for (const file of ['background.js', 'content.js', 'popup.js']) {
  fs.copyFileSync(path.join(distChrome, file), path.join(distFirefox, file));
}
for (const file of staticFiles) {
  const base = path.basename(file);
  fs.copyFileSync(file, path.join(distChrome, base));
  fs.copyFileSync(file, path.join(distFirefox, base));
}

// Copy compiled WASM pkg/ into both targets
const pkgDir = path.resolve('pkg');
if (fs.existsSync(pkgDir)) {
  for (const dir of [distChrome, distFirefox]) {
    const destPkg = path.join(dir, 'pkg');
    fs.mkdirSync(destPkg, { recursive: true });
    for (const name of fs.readdirSync(pkgDir)) {
      if (name.endsWith('.js') || name.endsWith('.wasm') || name.endsWith('.d.ts')) {
        fs.copyFileSync(path.join(pkgDir, name), path.join(destPkg, name));
      }
    }
  }
}

console.log('Built secret-git MV3 extensions into dist/ (Chrome) and dist-firefox/ (Firefox)');
