import { renderPlaintextFileHtml } from '../shared/diff';
import type {
  DecryptBlobFn,
  DecryptDiffFn,
  FetchRawFn,
  GitProviderAdapter,
  RepoContext,
} from './types';

const SGIT_MAGIC = [0x53, 0x47, 0x49, 0x54]; // "SGIT"

function hasSgitMagic(bytes: Uint8Array): boolean {
  return (
    bytes.length >= 28 &&
    bytes[0] === SGIT_MAGIC[0] &&
    bytes[1] === SGIT_MAGIC[1] &&
    bytes[2] === SGIT_MAGIC[2] &&
    bytes[3] === SGIT_MAGIC[3]
  );
}

function buildRawGitHubUrl(owner: string, repo: string, ref: string, filePath: string): string {
  const encodedPath = filePath
    .split('/')
    .map(encodeURIComponent)
    .join('/');
  return `https://github.com/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/raw/${encodeURIComponent(ref)}/${encodedPath}`;
}

async function fetchRawGitHubFile(
  fetchRaw: FetchRawFn,
  owner: string,
  repo: string,
  ref: string,
  filePath: string,
): Promise<Uint8Array | null> {
  return fetchRaw(buildRawGitHubUrl(owner, repo, ref, filePath));
}

async function fetchTextGitHubFile(
  fetchRaw: FetchRawFn,
  owner: string,
  repo: string,
  ref: string,
  filePath: string,
): Promise<string | null> {
  const bytes = await fetchRawGitHubFile(fetchRaw, owner, repo, ref, filePath);
  if (!bytes) return null;
  return new TextDecoder().decode(bytes);
}

function parseActiveEpoch(configToml: string): number {
  const match = configToml.match(/active_epoch\s*=\s*(\d+)/);
  return match ? Number.parseInt(match[1], 10) : 0;
}

function resolvePrRefs(): { baseRef: string; headRef: string } {
  const baseRef =
    document.querySelector<HTMLElement>('.base-ref')?.textContent?.trim() ??
    document.querySelector<HTMLElement>('[data-testid="base-ref"]')?.textContent?.trim() ??
    'main';
  const headRef =
    document.querySelector<HTMLElement>('.head-ref')?.textContent?.trim() ??
    document.querySelector<HTMLElement>('[data-testid="head-ref"]')?.textContent?.trim() ??
    'HEAD';
  return { baseRef, headRef };
}

export class GitHubAdapter implements GitProviderAdapter {
  readonly name = 'github';

  detect(url: URL): RepoContext | null {
    if (url.hostname !== 'github.com') return null;
    const parts = url.pathname.split('/').filter(Boolean);
    if (parts.length < 2) return null;

    const [owner, repo] = parts;
    const repoKey = `github:${owner}/${repo}`;

    // /<owner>/<repo>/blob/<ref>/<path...>
    if (parts[2] === 'blob' && parts.length >= 5) {
      return {
        provider: 'github',
        owner,
        repo,
        repoKey,
        pageKind: 'file',
        ref: parts[3],
        filePath: parts.slice(4).join('/'),
      };
    }

    // /<owner>/<repo>/pull/<id>/files (or /changes in newer GitHub UI)
    if (parts[2] === 'pull' && parts[3] && (parts[4] === 'files' || parts[4] === 'changes')) {
      return {
        provider: 'github',
        owner,
        repo,
        repoKey,
        pageKind: 'pr-files',
        prNumber: parts[3],
      };
    }

    return {
      provider: 'github',
      owner,
      repo,
      repoKey,
      pageKind: 'other',
    };
  }

  async fetchEnvelopes(
    ctx: RepoContext,
    fingerprint: string,
    fetchRaw: FetchRawFn,
  ): Promise<string[]> {
    const candidateRefs = ctx.ref
      ? [ctx.ref]
      : ctx.pageKind === 'pr-files'
        ? [resolvePrRefs().headRef, resolvePrRefs().baseRef, 'HEAD']
        : ['HEAD'];

    let refUsed = candidateRefs[0];
    let configToml: string | null = null;
    for (const candidate of candidateRefs) {
      configToml = await fetchTextGitHubFile(
        fetchRaw,
        ctx.owner,
        ctx.repo,
        candidate,
        '.secret-git/config.toml',
      );
      if (configToml) {
        refUsed = candidate;
        break;
      }
    }
    if (!configToml) return [];

    const maxEpoch = parseActiveEpoch(configToml);
    const envelopes: string[] = [];

    for (let epoch = 0; epoch <= maxEpoch; epoch++) {
      const envJson = await fetchTextGitHubFile(
        fetchRaw,
        ctx.owner,
        ctx.repo,
        refUsed,
        `.secret-git/keys/epoch-${epoch}/${fingerprint}.env`,
      );
      if (envJson) {
        envelopes.push(envJson);
      }
    }
    return envelopes;
  }

  async processPage(
    ctx: RepoContext,
    fetchRaw: FetchRawFn,
    decryptBlob: DecryptBlobFn,
    decryptDiff: DecryptDiffFn,
  ): Promise<void> {
    if (ctx.pageKind === 'file' && ctx.ref && ctx.filePath) {
      await this.processFileView(ctx, fetchRaw, decryptBlob);
    } else if (ctx.pageKind === 'pr-files') {
      await this.processPrFilesView(ctx, fetchRaw, decryptDiff);
    }
  }

  private async processFileView(
    ctx: RepoContext,
    fetchRaw: FetchRawFn,
    decryptBlob: DecryptBlobFn,
  ): Promise<void> {
    if (document.querySelector('[data-sgit-mounted="file"]')) return;
    if (!ctx.ref || !ctx.filePath) return;

    // Prefer GitHub's native raw link when present (handles branch names containing '/').
    const rawAnchor =
      document.querySelector<HTMLAnchorElement>('a[data-testid="raw-button"]') ??
      document.querySelector<HTMLAnchorElement>('a#raw-url');
    const rawUrl = rawAnchor?.href
      ? rawAnchor.href
      : buildRawGitHubUrl(ctx.owner, ctx.repo, ctx.ref, ctx.filePath);

    const raw = await fetchRaw(rawUrl);
    if (!raw || !hasSgitMagic(raw)) return;

    const plaintext = await decryptBlob(ctx.repoKey, raw);

    const host =
      document.querySelector('[data-testid="raw-blob-view"]') ??
      document.querySelector('[data-testid="code-view-container"]') ??
      document.querySelector('.Box-body') ??
      document.querySelector('main');
    if (!host) return;

    const container = document.createElement('div');
    container.dataset.sgitMounted = 'file';
    container.innerHTML = renderPlaintextFileHtml(ctx.filePath, plaintext);
    const copyBtn = container.querySelector('.sgit-copy-btn');
    copyBtn?.addEventListener('click', () => {
      void navigator.clipboard.writeText(plaintext);
      copyBtn.textContent = 'Copied!';
      setTimeout(() => {
        copyBtn.textContent = 'Copy plaintext';
      }, 1500);
    });

    host.prepend(container);
  }

  private async processPrFilesView(
    ctx: RepoContext,
    fetchRaw: FetchRawFn,
    decryptDiff: DecryptDiffFn,
  ): Promise<void> {
    const fileCards = document.querySelectorAll<HTMLElement>(
      '.file[data-tagsearch-path], div[data-file-path], [data-testid="diff-file"], copilot-diff-entry',
    );
    if (fileCards.length === 0) return;

    const { baseRef, headRef } = resolvePrRefs();

    for (const card of fileCards) {
      if (card.dataset.sgitMounted === 'pr-file') continue;

      const filePath =
        card.getAttribute('data-tagsearch-path') ??
        card.getAttribute('data-file-path') ??
        card.querySelector<HTMLElement>('.file-info a[title]')?.getAttribute('title') ??
        card.querySelector<HTMLElement>('a[title]')?.getAttribute('title');
      if (!filePath) continue;

      // Only attempt decryption on files GitHub marks as binary / unshown
      const text = card.textContent ?? '';
      if (!text.includes('Binary file not shown') && !text.includes('SGIT')) {
        continue;
      }

      card.dataset.sgitMounted = 'pr-file';

      const [baseBytes, headBytes] = await Promise.all([
        fetchRawGitHubFile(fetchRaw, ctx.owner, ctx.repo, baseRef, filePath),
        fetchRawGitHubFile(fetchRaw, ctx.owner, ctx.repo, headRef, filePath),
      ]);

      const encryptedBase = baseBytes && hasSgitMagic(baseBytes) ? baseBytes : null;
      const encryptedHead = headBytes && hasSgitMagic(headBytes) ? headBytes : null;
      if (!encryptedBase && !encryptedHead) continue;

      const rendered = await decryptDiff(ctx.repoKey, filePath, encryptedBase, encryptedHead);
      const body =
        card.querySelector('.js-file-content') ??
        card.querySelector('.data') ??
        card.querySelector('[data-testid="diff-file-body"]') ??
        card;

      const wrapper = document.createElement('div');
      wrapper.innerHTML = rendered.html;
      body.innerHTML = '';
      body.appendChild(wrapper);
    }
  }
}
