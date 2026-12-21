declare module '*secret_git_wasm.js' {
  export default function init(module_or_path?: string | URL | Request | Response | BufferSource | WebAssembly.Module): Promise<unknown>;
  export function unlock_identity(encryptedJson: string, passphrase: string): string;
  export function unwrap_repo_key(secret: string, envelopeJson: string): string;
  export function is_encrypted_blob(bytes: Uint8Array): boolean;
  export function decrypt_blob_bytes(keyringJson: string, ciphertext: Uint8Array): Uint8Array;
  export function decrypt_blob_utf8(keyringJson: string, ciphertext: Uint8Array): string;
}
