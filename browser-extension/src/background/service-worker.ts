import initWasm, {
  decrypt_blob_utf8,
  unlock_identity,
  unwrap_repo_key,
} from './pkg/secret_git_wasm.js';
import { renderUnifiedDiffHtml } from '../shared/diff';
import type {
  EpochKeyDto,
  ExtensionMessage,
  ExtensionResponse,
  StatusResponse,
} from '../shared/types';

// Use `browser` (Promise-based in Firefox) when available, falling back to `chrome` (Promise-based in MV3 Chrome).
const extApi: typeof chrome =
  (globalThis as unknown as { browser?: typeof chrome }).browser ?? chrome;

let wasmReady: Promise<void> | null = null;
let memSessionIdentity: { fingerprint: string; secret: string } | null = null;
const repoKeyrings = new Map<string, EpochKeyDto[]>();

async function ensureWasm(): Promise<void> {
  if (!wasmReady) {
    wasmReady = initWasm(extApi.runtime.getURL('pkg/secret_git_wasm_bg.wasm')).then(() => undefined);
  }
  await wasmReady;
}

function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function bytesToBase64(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function isAllowedGitHubRawUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    return (
      parsed.protocol === 'https:' &&
      (parsed.hostname === 'github.com' || parsed.hostname === 'raw.githubusercontent.com')
    );
  } catch {
    return false;
  }
}

async function getSessionIdentity(): Promise<{ fingerprint: string; secret: string } | null> {
  if (memSessionIdentity) {
    return memSessionIdentity;
  }
  if (extApi.storage.session) {
    const res = await extApi.storage.session.get(['sgit_secret', 'sgit_fingerprint']);
    if (typeof res.sgit_secret === 'string' && typeof res.sgit_fingerprint === 'string') {
      memSessionIdentity = { fingerprint: res.sgit_fingerprint, secret: res.sgit_secret };
      return memSessionIdentity;
    }
  }
  return null;
}

async function setSessionIdentity(identity: { fingerprint: string; secret: string }): Promise<void> {
  memSessionIdentity = identity;
  if (extApi.storage.session) {
    await extApi.storage.session.set({
      sgit_secret: identity.secret,
      sgit_fingerprint: identity.fingerprint,
    });
  }
}

async function clearSessionIdentity(): Promise<void> {
  memSessionIdentity = null;
  if (extApi.storage.session) {
    await extApi.storage.session.remove(['sgit_secret', 'sgit_fingerprint']);
  }
}

async function handleMessage(msg: ExtensionMessage): Promise<ExtensionResponse> {
  try {
    switch (msg.type) {
      case 'GET_STATUS': {
        const local = await extApi.storage.local.get('sgit_encrypted_identity');
        const session = await getSessionIdentity();
        const data: StatusResponse = {
          hasIdentity: typeof local.sgit_encrypted_identity === 'string',
          unlocked: session !== null,
          fingerprint: session?.fingerprint ?? null,
          cachedRepos: Array.from(repoKeyrings.keys()),
        };
        return { ok: true, data };
      }

      case 'SAVE_IDENTITY': {
        JSON.parse(msg.encryptedIdentityJson);
        await extApi.storage.local.set({
          sgit_encrypted_identity: msg.encryptedIdentityJson,
        });
        return { ok: true, data: true };
      }

      case 'UNLOCK_IDENTITY': {
        const local = await extApi.storage.local.get('sgit_encrypted_identity');
        if (typeof local.sgit_encrypted_identity !== 'string') {
          return { ok: false, error: 'No identity imported yet. Import identity.json first.' };
        }
        await ensureWasm();
        const unlocked = JSON.parse(
          unlock_identity(local.sgit_encrypted_identity, msg.passphrase),
        ) as { fingerprint: string; secret: string };

        repoKeyrings.clear();
        await setSessionIdentity({
          secret: unlocked.secret,
          fingerprint: unlocked.fingerprint,
        });
        return { ok: true, data: { fingerprint: unlocked.fingerprint } };
      }

      case 'LOCK': {
        repoKeyrings.clear();
        await clearSessionIdentity();
        return { ok: true, data: true };
      }

      case 'FETCH_RAW': {
        if (!isAllowedGitHubRawUrl(msg.url)) {
          return { ok: false, error: 'Refused to fetch disallowed URL' };
        }
        const resp = await fetch(msg.url, { credentials: 'include' });
        if (!resp.ok) {
          return { ok: true, data: null };
        }
        const bytes = new Uint8Array(await resp.arrayBuffer());
        return { ok: true, data: bytesToBase64(bytes) };
      }

      case 'UNWRAP_REPO': {
        const session = await getSessionIdentity();
        if (!session) {
          return { ok: false, error: 'Identity is locked' };
        }
        await ensureWasm();
        const keys: EpochKeyDto[] = [];
        for (const envJson of msg.envelopesJson) {
          const dto = JSON.parse(unwrap_repo_key(session.secret, envJson)) as EpochKeyDto;
          keys.push(dto);
        }
        if (keys.length === 0) {
          return { ok: false, error: 'No matching key envelopes found for your identity' };
        }
        repoKeyrings.set(msg.repoKey, keys);
        return { ok: true, data: { epochs: keys.map((k) => k.epoch) } };
      }

      case 'DECRYPT_BLOB': {
        const keys = repoKeyrings.get(msg.repoKey);
        if (!keys) {
          return { ok: false, error: `Repository ${msg.repoKey} is not unlocked` };
        }
        await ensureWasm();
        const ct = base64ToBytes(msg.ciphertextB64);
        const plaintext = decrypt_blob_utf8(JSON.stringify(keys), ct);
        return { ok: true, data: plaintext };
      }

      case 'DECRYPT_DIFF': {
        const keys = repoKeyrings.get(msg.repoKey);
        if (!keys) {
          return { ok: false, error: `Repository ${msg.repoKey} is not unlocked` };
        }
        await ensureWasm();
        const keyringJson = JSON.stringify(keys);
        const baseText = msg.baseB64
          ? decrypt_blob_utf8(keyringJson, base64ToBytes(msg.baseB64))
          : '';
        const headText = msg.headB64
          ? decrypt_blob_utf8(keyringJson, base64ToBytes(msg.headB64))
          : '';
        const rendered = renderUnifiedDiffHtml(msg.filePath, baseText, headText);
        return { ok: true, data: rendered };
      }
    }
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

(globalThis as unknown as { __sgitHandleMessage?: typeof handleMessage }).__sgitHandleMessage =
  handleMessage;

extApi.runtime.onMessage.addListener((msg: ExtensionMessage, _sender, sendResponse) => {
  void handleMessage(msg).then(sendResponse);
  return true;
});
