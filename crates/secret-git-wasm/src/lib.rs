//! WebAssembly bindings exposing `secret-git-core` (X25519MLKEM768 + STREAM ChaCha20-Poly1305)
//! to the browser extension service worker.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use secret_git_core::{
    decrypt_blob, is_encrypted, EncryptedIdentity, KeyEnvelope, KeyRing, RepoKey, SecretIdentity,
};
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

#[derive(Serialize)]
struct UnlockedIdentity {
    fingerprint: String,
    secret: String,
}

#[derive(Serialize, Deserialize)]
struct EpochKeyDto {
    epoch: u32,
    dek_b64: String,
}

fn to_js_err(e: impl std::fmt::Display) -> JsValue {
    JsValue::from_str(&e.to_string())
}

/// Decrypt an Argon2id-protected identity JSON file with the user's passphrase.
/// Returns JSON: `{ "fingerprint": "...", "secret": "sgit-sec-v1:..." }`.
#[wasm_bindgen]
pub fn unlock_identity(encrypted_identity_json: &str, passphrase: &str) -> Result<String, JsValue> {
    let enc = EncryptedIdentity::from_json(encrypted_identity_json).map_err(to_js_err)?;
    let id = enc.decrypt(passphrase).map_err(to_js_err)?;
    let out = UnlockedIdentity {
        fingerprint: id.fingerprint(),
        secret: id.to_secret_string().to_string(),
    };
    serde_json::to_string(&out).map_err(to_js_err)
}

/// Decapsulate an `X25519MLKEM768` `.env` file using the unlocked secret string.
/// Returns JSON: `{ "epoch": 0, "dek_b64": "..." }`.
#[wasm_bindgen]
pub fn unwrap_repo_key(secret_string: &str, envelope_json: &str) -> Result<String, JsValue> {
    let id = SecretIdentity::from_secret_string(secret_string).map_err(to_js_err)?;
    let env = KeyEnvelope::from_json(envelope_json).map_err(to_js_err)?;
    let key = env.unwrap(&id).map_err(to_js_err)?;
    let dto = EpochKeyDto {
        epoch: key.epoch,
        dek_b64: B64.encode(key.as_bytes()),
    };
    serde_json::to_string(&dto).map_err(to_js_err)
}

/// Fast check whether raw blob bytes start with the `SGIT` encrypted header.
#[wasm_bindgen]
pub fn is_encrypted_blob(bytes: &[u8]) -> bool {
    is_encrypted(bytes)
}

fn parse_keyring(keyring_json: &str) -> Result<KeyRing, JsValue> {
    let entries: Vec<EpochKeyDto> = serde_json::from_str(keyring_json).map_err(to_js_err)?;
    let mut ring = KeyRing::default();
    for entry in entries {
        let raw = B64.decode(&entry.dek_b64).map_err(to_js_err)?;
        let dek: [u8; 32] = raw
            .try_into()
            .map_err(|_| JsValue::from_str("invalid 32-byte DEK length"))?;
        ring.insert(RepoKey::from_bytes(entry.epoch, dek));
    }
    Ok(ring)
}

/// Decrypt an encrypted Git blob using the repo's unwrapped epoch keys JSON array.
#[wasm_bindgen]
pub fn decrypt_blob_bytes(keyring_json: &str, ciphertext: &[u8]) -> Result<Vec<u8>, JsValue> {
    let ring = parse_keyring(keyring_json)?;
    decrypt_blob(&ring, ciphertext).map_err(to_js_err)
}

/// Decrypt an encrypted Git blob and decode as UTF-8 text (lossy fallback for binary files).
#[wasm_bindgen]
pub fn decrypt_blob_utf8(keyring_json: &str, ciphertext: &[u8]) -> Result<String, JsValue> {
    let bytes = decrypt_blob_bytes(keyring_json, ciphertext)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use secret_git_core::encrypt_blob;

    #[test]
    fn wasm_api_roundtrip_matches_core() {
        let id = SecretIdentity::generate().unwrap();
        let enc_id = id.encrypt_with_params("pw", 4096, 1, 1).unwrap();
        let unlocked_json = unlock_identity(&enc_id.to_json().unwrap(), "pw").unwrap();
        let unlocked: serde_json::Value = serde_json::from_str(&unlocked_json).unwrap();
        let secret = unlocked["secret"].as_str().unwrap();

        let repo_key = RepoKey::generate(0).unwrap();
        let env = KeyEnvelope::wrap(&id.public_identity(), &repo_key).unwrap();
        let epoch_json = unwrap_repo_key(secret, &env.to_json().unwrap()).unwrap();
        let keyring_json = format!("[{epoch_json}]");

        let pt = b"fn secret() -> u32 { 42 }\n";
        let ct = encrypt_blob(&repo_key, pt).unwrap();
        assert!(is_encrypted_blob(&ct));
        let dec = decrypt_blob_utf8(&keyring_json, &ct).unwrap();
        assert_eq!(dec, "fn secret() -> u32 { 42 }\n");
    }
}
