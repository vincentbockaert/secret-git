import { GitHubAdapter } from '../providers/github';
import type { FetchRawFn, GitProviderAdapter } from '../providers/types';
import type { ExtensionMessage, ExtensionResponse, StatusResponse } from '../shared/types';

const adapters: GitProviderAdapter[] = [new GitHubAdapter()];

function bytesToBase64(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function sendMessage<T>(msg: ExtensionMessage): Promise<T> {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage(msg, (resp: ExtensionResponse<T> | undefined) => {
      const lastErr = chrome.runtime.lastError;
      if (lastErr) {
        reject(new Error(lastErr.message ?? 'Extension messaging error'));
        return;
      }
      if (!resp || !resp.ok) {
        reject(new Error(resp?.error ?? 'Background worker failed'));
        return;
      }
      resolve(resp.data);
    });
  });
}

const fetchRaw: FetchRawFn = async (url: string) => {
  const b64 = await sendMessage<string | null>({ type: 'FETCH_RAW', url });
  return b64 ? base64ToBytes(b64) : null;
};

let inFlight = false;

async function runDecryptionPass(): Promise<void> {
  if (inFlight) return;
  inFlight = true;
  try {
    const url = new URL(window.location.href);
    const adapter = adapters.find((a) => a.detect(url) !== null);
    if (!adapter) return;
    const ctx = adapter.detect(url);
    if (!ctx || ctx.pageKind === 'other') return;

    const status = await sendMessage<StatusResponse>({ type: 'GET_STATUS' });
    if (!status.unlocked || !status.fingerprint) return;

    if (!status.cachedRepos.includes(ctx.repoKey)) {
      const envelopes = await adapter.fetchEnvelopes(ctx, status.fingerprint, fetchRaw);
      if (envelopes.length === 0) return;
      await sendMessage({
        type: 'UNWRAP_REPO',
        repoKey: ctx.repoKey,
        envelopesJson: envelopes,
      });
    }

    await adapter.processPage(
      ctx,
      fetchRaw,
      async (repoKey, bytes) =>
        sendMessage<string>({
          type: 'DECRYPT_BLOB',
          repoKey,
          ciphertextB64: bytesToBase64(bytes),
        }),
      async (repoKey, filePath, baseBytes, headBytes) =>
        sendMessage<{ html: string; additions: number; deletions: number }>({
          type: 'DECRYPT_DIFF',
          repoKey,
          filePath,
          baseB64: baseBytes ? bytesToBase64(baseBytes) : null,
          headB64: headBytes ? bytesToBase64(headBytes) : null,
        }),
    );
  } catch (err) {
    console.debug('[secret-git]', err);
  } finally {
    inFlight = false;
  }
}

void runDecryptionPass();

// Re-run on GitHub Turbo/PJAX SPA navigation
document.addEventListener('turbo:load', () => void runDecryptionPass());
const observer = new MutationObserver(() => {
  void runDecryptionPass();
});
observer.observe(document.body, { childList: true, subtree: true });
