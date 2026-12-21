import * as esbuild from 'esbuild';
import fs from 'node:fs';
import path from 'node:path';

const distDir = path.resolve('dist');
fs.rmSync(distDir, { recursive: true, force: true });
fs.mkdirSync(distDir, { recursive: true });

await esbuild.build({
  entryPoints: {
    background: 'src/background/service-worker.ts',
    content: 'src/content/index.ts',
    popup: 'src/popup/popup.ts',
  },
  outdir: distDir,
  bundle: true,
  format: 'esm',
  target: 'es2022',
  sourcemap: false,
  external: ['./pkg/secret_git_wasm.js'],
});

for (const file of ['manifest.json', 'src/popup/popup.html', 'src/popup/popup.css', 'src/content/content.css']) {
  fs.copyFileSync(file, path.join(distDir, path.basename(file)));
}

const pkgDir = path.resolve('pkg');
if (fs.existsSync(pkgDir)) {
  const destPkg = path.join(distDir, 'pkg');
  fs.mkdirSync(destPkg, { recursive: true });
  for (const name of fs.readdirSync(pkgDir)) {
    if (name.endsWith('.js') || name.endsWith('.wasm') || name.endsWith('.d.ts')) {
      fs.copyFileSync(path.join(pkgDir, name), path.join(destPkg, name));
    }
  }
}

console.log('Built secret-git MV3 extension into dist/');
