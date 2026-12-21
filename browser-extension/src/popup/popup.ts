import type { ExtensionMessage, ExtensionResponse, StatusResponse } from '../shared/types';

const badgeEl = document.getElementById('badge') as HTMLSpanElement;
const fpEl = document.getElementById('fingerprint-row') as HTMLDivElement;
const reposEl = document.getElementById('repos-row') as HTMLDivElement;
const fileInput = document.getElementById('id-file') as HTMLInputElement;
const passInput = document.getElementById('passphrase') as HTMLInputElement;
const unlockBtn = document.getElementById('unlock-btn') as HTMLButtonElement;
const lockBtn = document.getElementById('lock-btn') as HTMLButtonElement;
const msgEl = document.getElementById('message') as HTMLParagraphElement;

function send<T>(msg: ExtensionMessage): Promise<T> {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage(msg, (resp: ExtensionResponse<T> | undefined) => {
      const lastErr = chrome.runtime.lastError;
      if (lastErr) {
        reject(new Error(lastErr.message ?? 'Extension communication failed'));
        return;
      }
      if (!resp || !resp.ok) {
        reject(new Error(resp?.error ?? 'Extension communication failed'));
        return;
      }
      resolve(resp.data);
    });
  });
}

async function refresh(): Promise<void> {
  const status = await send<StatusResponse>({ type: 'GET_STATUS' });
  badgeEl.textContent = status.unlocked ? 'UNLOCKED' : 'LOCKED';
  badgeEl.className = `badge ${status.unlocked ? 'badge-unlocked' : 'badge-locked'}`;
  fpEl.innerHTML = status.fingerprint
    ? `Identity: <strong>${status.fingerprint}</strong>`
    : status.hasIdentity
      ? 'Identity: <strong>imported (locked)</strong>'
      : 'Identity: <strong>not loaded</strong>';
  reposEl.innerHTML = `Unlocked repos: <strong>${status.cachedRepos.length}</strong>`;
}

fileInput.addEventListener('change', async () => {
  const file = fileInput.files?.[0];
  if (!file) return;
  try {
    const text = await file.text();
    await send({ type: 'SAVE_IDENTITY', encryptedIdentityJson: text });
    msgEl.textContent = 'Encrypted identity imported.';
    await refresh();
  } catch (err) {
    msgEl.textContent = `Import failed: ${err instanceof Error ? err.message : String(err)}`;
  }
});

unlockBtn.addEventListener('click', async () => {
  const passphrase = passInput.value;
  if (!passphrase) {
    msgEl.textContent = 'Enter your passphrase first.';
    return;
  }
  msgEl.textContent = 'Deriving key (Argon2id)...';
  try {
    await send({ type: 'UNLOCK_IDENTITY', passphrase });
    passInput.value = '';
    msgEl.textContent = 'Unlocked! Reload GitHub tab to decrypt files/PRs.';
    await refresh();
  } catch (err) {
    msgEl.textContent = `Unlock failed: ${err instanceof Error ? err.message : String(err)}`;
  }
});

lockBtn.addEventListener('click', async () => {
  await send({ type: 'LOCK' });
  msgEl.textContent = 'Session keys wiped.';
  await refresh();
});

void refresh();
