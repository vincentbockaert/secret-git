export type PageKind = 'file' | 'pr-files' | 'other';

export interface RepoContext {
  provider: 'github' | 'gitlab' | 'bitbucket';
  owner: string;
  repo: string;
  repoKey: string;
  pageKind: PageKind;
  ref?: string;
  filePath?: string;
  prNumber?: string;
}

export type FetchRawFn = (url: string) => Promise<Uint8Array | null>;

/**
 * Provider-agnostic adapter interface.
 * Implement this interface to add GitLab or Bitbucket support without changing core crypto or UI logic.
 */
export interface GitProviderAdapter {
  readonly name: string;
  detect(url: URL): RepoContext | null;
  fetchEnvelopes(ctx: RepoContext, fingerprint: string, fetchRaw: FetchRawFn): Promise<string[]>;
  processPage(
    ctx: RepoContext,
    fetchRaw: FetchRawFn,
    decryptBlob: DecryptBlobFn,
    decryptDiff: DecryptDiffFn,
  ): Promise<void>;
}

export type DecryptBlobFn = (repoKey: string, bytes: Uint8Array) => Promise<string>;
export type DecryptDiffFn = (
  repoKey: string,
  filePath: string,
  baseBytes: Uint8Array | null,
  headBytes: Uint8Array | null,
) => Promise<{ html: string; additions: number; deletions: number }>;
