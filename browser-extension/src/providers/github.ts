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

function resolvePrRefs(owner: string, repo: string): { baseRef: string; headRef: string } {
  // 1. Classic GitHub PR UI
  const classicBase =
    document.querySelector<HTMLElement>('.base-ref')?.textContent?.trim() ??
    document.querySelector<HTMLElement>('[data-testid="base-ref"]')?.textContent?.trim();
  const classicHead =
    document.querySelector<HTMLElement>('.head-ref')?.textContent?.trim() ??
    document.querySelector<HTMLElement>('[data-testid="head-ref"]')?.textContent?.trim();
  if (classicBase && classicHead) {
    return { baseRef: classicBase, headRef: classicHead };
  }

  // 2. Modern GitHub React PR UI (`/pull/<id>/changes`): branch links in the PR header
  const treePrefix = `/${owner}/${repo}/tree/`;
  const branchLinks = Array.from(document.querySelectorAll<HTMLAnchorElement>(`a[href^="${treePrefix}"]`))
    .map((a) => {
      const href = a.getAttribute('href') ?? '';
      return decodeURIComponent(href.slice(treePrefix.length).split(/[?#]/)[0]);
    })
    .filter(Boolean);
  if (branchLinks.length >= 2) {
    return { baseRef: branchLinks[0], headRef: branchLinks[1] };
  }

  // 3. Embedded React JSON payload fallback
  for (const script of document.querySelectorAll<HTMLScriptElement>('script[type="application/json"]')) {
    const txt = script.textContent ?? '';
    if (!txt.includes('headRefName') && !txt.includes('baseRefName')) continue;
    const baseMatch = txt.match(/"baseRefName"\s*:\s*"([^"]+)"/);
    const headMatch = txt.match(/"headRefName"\s*:\s*"([^"]+)"/);
    if (baseMatch && headMatch) {
      return { baseRef: baseMatch[1], headRef: headMatch[1] };
    }
  }

  return {
    baseRef: classicBase ?? branchLinks[0] ?? 'main',
    headRef: classicHead ?? branchLinks[1] ?? 'HEAD',
  };
}

function extractFilePathFromCard(card: HTMLElement): string | null {
  const attr =
    card.getAttribute('data-tagsearch-path') ??
    card.getAttribute('data-file-path') ??
    card.querySelector<HTMLElement>('[data-path]')?.getAttribute('data-path') ??
    card.querySelector<HTMLElement>('clipboard-copy[value]')?.getAttribute('value') ??
    card.querySelector<HTMLElement>('.file-info a[title]')?.getAttribute('title') ??
    card.querySelector<HTMLElement>('a[title]')?.getAttribute('title');
  if (attr && attr.trim().length > 0) {
    return attr.trim();
  }

  // Modern React `/changes` diff header: look for a code/link/heading containing the relative file path
  const candidates = card.querySelectorAll<HTMLElement>('h3 a, h3 code, [class*="file-name"], [class*="FileName"], a[href*="#diff-"], code');
  for (const el of candidates) {
    const text = el.textContent?.trim() ?? '';
    if (text && !text.includes(' ') && text.length < 300) {
      return text;
    }
  }
  return null;
}

function findPrBinaryFileTargets(): Array<{ card: HTMLElement; body: HTMLElement; filePath: string }> {
  const results: Array<{ card: HTMLElement; body: HTMLElement; filePath: string }> = [];
  const seenCards = new Set<HTMLElement>();

  // 1. Classic & known test-id diff cards
  const knownCards = document.querySelectorAll<HTMLElement>(
    '.file[data-tagsearch-path], div[data-file-path], [data-testid="diff-file"], copilot-diff-entry',
  );
  for (const card of knownCards) {
    if (card.dataset.sgitMounted === 'pr-file') continue;
    const text = card.textContent ?? '';
    if (!text.includes('Binary file not shown') && !text.includes('SGIT')) continue;
    const filePath = extractFilePathFromCard(card);
    if (!filePath) continue;
    const body =
      card.querySelector<HTMLElement>('.js-file-content') ??
      card.querySelector<HTMLElement>('.data') ??
      card.querySelector<HTMLElement>('[data-testid="diff-file-body"]') ??
      card;
    seenCards.add(card);
    results.push({ card, body, filePath });
  }

  // 2. React `/pull/<id>/changes` fallback: locate "Binary file not shown." nodes directly
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  let node: Node | null = walker.nextNode();
  while (node) {
    const val = node.nodeValue?.trim() ?? '';
    if (val === 'Binary file not shown.' || val === 'Binary file not shown') {
      const parentEl = node.parentElement;
      if (parentEl && !parentEl.closest('[data-sgit-mounted="pr-file"]')) {
        const card =
          parentEl.closest<HTMLElement>(
            '[id^="diff-"], [data-file-path], .file, section, [class*="Diff-module"], [class*="diff-entry"]',
          ) ?? parentEl.parentElement?.parentElement;
        if (card && !seenCards.has(card) && card.dataset.sgitMounted !== 'pr-file') {
          const filePath = extractFilePathFromCard(card);
          if (filePath) {
            seenCards.add(card);
            results.push({ card, body: parentEl, filePath });
          }
        }
      }
    }
    node = walker.nextNode();
  }

  return results;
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

    // /<owner>/<repo>/pull/<id>/files (classic) or /changes (React UI)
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
    const refs = ctx.pageKind === 'pr-files' ? resolvePrRefs(ctx.owner, ctx.repo) : null;
    const candidateRefs = ctx.ref
      ? [ctx.ref]
      : refs
        ? [refs.headRef, refs.baseRef, 'HEAD']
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
    const targets = findPrBinaryFileTargets();
    if (targets.length === 0) return;

    const { baseRef, headRef } = resolvePrRefs(ctx.owner, ctx.repo);

    for (const { card, body, filePath } of targets) {
      if (card.dataset.sgitMounted === 'pr-file') continue;
      card.dataset.sgitMounted = 'pr-file';

      const [baseBytes, headBytes] = await Promise.all([
        fetchRawGitHubFile(fetchRaw, ctx.owner, ctx.repo, baseRef, filePath),
        fetchRawGitHubFile(fetchRaw, ctx.owner, ctx.repo, headRef, filePath),
      ]);

      const encryptedBase = baseBytes && hasSgitMagic(baseBytes) ? baseBytes : null;
      const encryptedHead = headBytes && hasSgitMagic(headBytes) ? headBytes : null;
      if (!encryptedBase && !encryptedHead) continue;

      const rendered = await decryptDiff(ctx.repoKey, filePath, encryptedBase, encryptedHead);
      const wrapper = document.createElement('div');
      wrapper.innerHTML = rendered.html;
      body.innerHTML = '';
      body.appendChild(wrapper);
    }
  }
}
