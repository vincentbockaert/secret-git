#!/usr/bin/env node
/**
 * One-time bootstrap script for the public encrypted GitHub acceptance fixture repository.
 *
 * Usage:
 *   ACCEPTANCE_REPO=vincentbockaert/secret-git-e2e-fixture \
 *   SECRET_GIT_PASSPHRASE=acceptance-test-pass \
 *   node scripts/setup-fixture.mjs
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const repoSlug = process.env.ACCEPTANCE_REPO ?? 'vincentbockaert/secret-git-e2e-fixture';
const passphrase = process.env.SECRET_GIT_PASSPHRASE ?? 'acceptance-test-pass';
const identityOut = path.resolve(
  process.env.SECRET_GIT_IDENTITY ?? path.join(os.homedir(), '.config', 'secret-git', 'acceptance-identity.json'),
);
const pubOut = identityOut.replace(/\.json$/, '.pub');

const exe = process.platform === 'win32' ? 'secret-git.exe' : 'secret-git';
const sgitBin = process.env.SECRET_GIT_BIN ?? path.resolve(process.cwd(), '..', 'target', 'release', exe);

function run(cmd, args, opts = {}) {
  return execFileSync(cmd, args, {
    stdio: 'inherit',
    ...opts,
    env: { ...process.env, ...opts.env },
  });
}

if (!fs.existsSync(sgitBin)) {
  console.error(`secret-git binary not found at ${sgitBin}. Run \`cargo build --release -p secret-git-cli\` first.`);
  process.exit(1);
}

if (!fs.existsSync(identityOut)) {
  fs.mkdirSync(path.dirname(identityOut), { recursive: true });
  run(sgitBin, ['keygen', '--output', identityOut, '--pub-output', pubOut], {
    env: { SECRET_GIT_PASSPHRASE: passphrase },
  });
}

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sgit-fixture-init-'));
try {
  run('git', ['init', '-b', 'main'], { cwd: tmpDir });
  run(sgitBin, ['init', '--identity', identityOut], {
    cwd: tmpDir,
    env: { SECRET_GIT_PASSPHRASE: passphrase },
  });

  fs.mkdirSync(path.join(tmpDir, 'src'), { recursive: true });
  fs.writeFileSync(
    path.join(tmpDir, 'src', 'fixture.rs'),
    '// Encrypted acceptance test fixture\npub const MARKER: &str = "INITIAL_ENCRYPTED_FIXTURE";\n',
  );

  run('git', ['add', '.'], { cwd: tmpDir });
  run('git', ['commit', '-m', 'chore: initialize secret-git E2EE acceptance fixture'], {
    cwd: tmpDir,
  });

  console.log(`\nCreating public fixture repo ${repoSlug} and pushing encrypted main branch...`);
  run('gh', ['repo', 'create', repoSlug, '--public', '--source=.', '--remote=origin', '--push'], {
    cwd: tmpDir,
  });

  console.log('\nFixture ready! Run acceptance tests locally with:');
  console.log(`  ACCEPTANCE_REPO=${repoSlug} \\`);
  console.log(`  SECRET_GIT_IDENTITY=${identityOut} \\`);
  console.log(`  SECRET_GIT_PASSPHRASE=${passphrase} \\`);
  console.log('  npm --prefix acceptance-tests run test:acceptance');
  console.log('\nView the HTML report & video recording afterwards with:');
  console.log('  npm --prefix acceptance-tests run report');
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
