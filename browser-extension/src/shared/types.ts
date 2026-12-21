export interface EpochKeyDto {
  epoch: number;
  dek_b64: string;
}

export interface StatusResponse {
  hasIdentity: boolean;
  unlocked: boolean;
  fingerprint: string | null;
  cachedRepos: string[];
}

export type ExtensionMessage =
  | { type: 'GET_STATUS' }
  | { type: 'SAVE_IDENTITY'; encryptedIdentityJson: string }
  | { type: 'UNLOCK_IDENTITY'; passphrase: string }
  | { type: 'LOCK' }
  | {
      type: 'FETCH_RAW';
      url: string;
    }
  | {
      type: 'UNWRAP_REPO';
      repoKey: string;
      envelopesJson: string[];
    }
  | {
      type: 'DECRYPT_BLOB';
      repoKey: string;
      ciphertextB64: string;
    }
  | {
      type: 'DECRYPT_DIFF';
      repoKey: string;
      filePath: string;
      baseB64: string | null;
      headB64: string | null;
    };

export interface OkResponse<T = unknown> {
  ok: true;
  data: T;
}

export interface ErrResponse {
  ok: false;
  error: string;
}

export type ExtensionResponse<T = unknown> = OkResponse<T> | ErrResponse;
