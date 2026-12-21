import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export interface AcceptanceRunContext {
  repoSlug: string;
  branchName: string;
  prNumber: string;
  prUrl: string;
  fixtureFilePath: string;
  addedFilePath: string;
  uniqueMarker: string;
  previousMarker: string;
  identityPath: string;
  passphrase: string;
  cleanup: () => Promise<void>;
}

const SGIT_MAGIC = Buffer.from([0x53, 0x47, 0x49, 0x54, 0x00, 0x01]);

function hasSgitHeader(buf: Buffer): boolean {
  return buf.length >= 28 && buf.subarray(0, 6).equals(SGIT_MAGIC);
}

function runCmd(
  cmd: string,
  args: string[],
  opts: { cwd?: string; env?: NodeJS.ProcessEnv } = {},
): string {
  return execFileSync(cmd, args, {
    cwd: opts.cwd,
    env: { ...process.env, ...opts.env },
    encoding: 'utf-8',
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trim();
}

export function resolveSecretGitBin(): string {
  if (process.env.SECRET_GIT_BIN) {
    return path.resolve(process.env.SECRET_GIT_BIN);
  }
  const exe = process.platform === 'win32' ? 'secret-git.exe' : 'secret-git';
  const releaseBin = path.resolve(process.cwd(), '..', 'target', 'release', exe);
  if (fs.existsSync(releaseBin)) return releaseBin;
  const debugBin = path.resolve(process.cwd(), '..', 'target', 'debug', exe);
  if (fs.existsSync(debugBin)) return debugBin;
  return exe;
}

export async function runLiveGitAcceptanceWorkflow(): Promise<AcceptanceRunContext> {
  const repoSlug = process.env.ACCEPTANCE_REPO ?? 'vincentbockaert/secret-git-e2e-fixture';
  const identityPath = process.env.SECRET_GIT_IDENTITY;
  const passphrase = process.env.SECRET_GIT_PASSPHRASE;

  if (!identityPath || !fs.existsSync(identityPath)) {
    throw new Error(
      'Missing SECRET_GIT_IDENTITY pointing to the test-only identity.json file (run `npm run setup:fixture` first).',
    );
  }
  if (!passphrase) {
    throw new Error('Missing SECRET_GIT_PASSPHRASE for the test-only identity.');
  }

  const sgitBin = resolveSecretGitBin();
  const runId = `${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
  const branchName = `acceptance-${runId}`;
  const uniqueMarker = `ACCEPTANCE_SECRET_MARKER_${runId}`;
  const fixtureFilePath = 'src/fixture.rs';
  const addedFilePath = `src/added_${runId}.rs`;

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'sgit-accept-'));
  const writerDir = path.join(tmpRoot, 'writer');
  const readerDir = path.join(tmpRoot, 'reader');

  const ghToken = process.env.ACCEPTANCE_GH_TOKEN ?? process.env.GH_TOKEN;
  const remoteUrl = ghToken
    ? `https://x-access-token:${ghToken}@github.com/${repoSlug}.git`
    : `https://github.com/${repoSlug}.git`;
  const ghEnv: NodeJS.ProcessEnv = ghToken ? { GH_TOKEN: ghToken } : {};
  const gitAuthorEnv: NodeJS.ProcessEnv = {
    GIT_AUTHOR_NAME: 'secret-git acceptance bot',
    GIT_AUTHOR_EMAIL: 'acceptance@secret-git.invalid',
    GIT_COMMITTER_NAME: 'secret-git acceptance bot',
    GIT_COMMITTER_EMAIL: 'acceptance@secret-git.invalid',
  };

  let prNumber = '';
  let prUrl = '';

  const cleanup = async (): Promise<void> => {
    try {
      if (prNumber) {
        runCmd(
          'gh',
          ['pr', 'close', prNumber, '--repo', repoSlug, '--delete-branch'],
          { env: ghEnv },
        );
      }
    } catch (err) {
      console.warn('[acceptance cleanup] failed to close PR:', err);
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  };

  try {
    // 1. Clone fixture repo as writer — verify raw file on disk is SGIT ciphertext before unlock
    runCmd('git', ['clone', '--depth', '1', remoteUrl, writerDir]);
    const rawBeforeUnlock = fs.readFileSync(path.join(writerDir, fixtureFilePath));
    if (!hasSgitHeader(rawBeforeUnlock)) {
      throw new Error(`Expected ${fixtureFilePath} to be SGIT ciphertext before unlock`);
    }

    // 2. Unlock writer workspace
    runCmd(sgitBin, ['unlock', '--identity', identityPath], {
      cwd: writerDir,
      env: { SECRET_GIT_PASSPHRASE: passphrase },
    });

    const originalPlaintext = fs.readFileSync(path.join(writerDir, fixtureFilePath), 'utf-8');
    const previousLine =
      originalPlaintext
        .split('\n')
        .find((l) => l.includes('pub const'))
        ?.trim() ?? originalPlaintext.trim();

    // 3. Create branch, edit encrypted file, add new encrypted file, verify local plaintext diff
    runCmd('git', ['checkout', '-b', branchName], { cwd: writerDir });
    const updatedPlaintext = [
      '// Encrypted acceptance test fixture',
      `pub const MARKER: &str = "${uniqueMarker}";`,
      `pub fn status() -> &'static str { "ok-${runId}" }`,
      '',
    ].join('\n');
    fs.writeFileSync(path.join(writerDir, fixtureFilePath), updatedPlaintext, 'utf-8');
    fs.writeFileSync(
      path.join(writerDir, addedFilePath),
      `pub fn added_${runId.replaceAll('-', '_')}() -> &'static str { "${uniqueMarker}" }\n`,
      'utf-8',
    );

    const localDiff = runCmd('git', ['diff', fixtureFilePath], { cwd: writerDir });
    if (!localDiff.includes(`+pub const MARKER: &str = "${uniqueMarker}";`)) {
      throw new Error('Local `git diff` via textconv did not display expected plaintext change');
    }

    runCmd('git', ['add', fixtureFilePath, addedFilePath], { cwd: writerDir });
    runCmd(sgitBin, ['verify', '--staged'], { cwd: writerDir });
    runCmd('git', ['commit', '-m', `test(acceptance): ${runId}`], {
      cwd: writerDir,
      env: gitAuthorEnv,
    });
    runCmd('git', ['push', '-u', 'origin', branchName], { cwd: writerDir });

    // 4. Open a real GitHub Pull Request
    prUrl = runCmd(
      'gh',
      [
        'pr',
        'create',
        '--repo',
        repoSlug,
        '--base',
        'main',
        '--head',
        branchName,
        '--title',
        `[acceptance] E2EE verification ${runId}`,
        '--body',
        'Automated end-to-end acceptance test PR (auto-closed after Playwright verification).',
      ],
      { env: ghEnv },
    );
    const prMatch = prUrl.match(/\/pull\/(\d+)/);
    if (!prMatch) {
      throw new Error(`Could not parse PR number from gh output: ${prUrl}`);
    }
    prNumber = prMatch[1];

    // 5. Verify GitHub's public raw endpoint ONLY serves ciphertext (zero plaintext!)
    const rawRemoteUrl = `https://raw.githubusercontent.com/${repoSlug}/${branchName}/${fixtureFilePath}`;
    const rawResp = await fetch(rawRemoteUrl);
    if (!rawResp.ok) {
      throw new Error(`Failed to fetch public raw blob ${rawRemoteUrl}: HTTP ${rawResp.status}`);
    }
    const rawRemoteBuf = Buffer.from(await rawResp.arrayBuffer());
    if (!hasSgitHeader(rawRemoteBuf)) {
      throw new Error('Remote GitHub blob does NOT start with SGIT\\x00\\x01 header!');
    }
    if (rawRemoteBuf.toString('utf-8').includes(uniqueMarker)) {
      throw new Error('LEAK DETECTED: Remote GitHub blob contains plaintext marker!');
    }

    // 6. Fresh clone on a second "machine" (reader), unlock, assert byte-for-byte plaintext equality
    runCmd('git', ['clone', '--branch', branchName, '--depth', '1', remoteUrl, readerDir]);
    const readerRaw = fs.readFileSync(path.join(readerDir, fixtureFilePath));
    if (!hasSgitHeader(readerRaw)) {
      throw new Error('Reader clone did not receive encrypted blob before unlock');
    }

    runCmd(sgitBin, ['unlock', '--identity', identityPath], {
      cwd: readerDir,
      env: { SECRET_GIT_PASSPHRASE: passphrase },
    });
    const readerPlain = fs.readFileSync(path.join(readerDir, fixtureFilePath), 'utf-8');
    if (readerPlain !== updatedPlaintext) {
      throw new Error('Reader unlocked plaintext does not match writer plaintext byte-for-byte');
    }

    return {
      repoSlug,
      branchName,
      prNumber,
      prUrl,
      fixtureFilePath,
      addedFilePath,
      uniqueMarker,
      previousMarker: previousLine,
      identityPath,
      passphrase,
      cleanup,
    };
  } catch (err) {
    await cleanup();
    throw err;
  }
}
