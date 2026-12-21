use crate::crypto::RepoKey;
use crate::error::{Error, Result};
use crate::identity::{PublicIdentity, SecretIdentity};
use crate::xwing::{self, CIPHERTEXT_LEN};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const ENVELOPE_WRAP_CONTEXT: &str = "secret-git v1 envelope-wrap";

/// Committed plaintext metadata in `.secret-git/config.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoConfig {
    pub version: u16,
    pub kem: String,
    pub cipher: String,
    pub active_epoch: u32,
}

impl Default for RepoConfig {
    fn default() -> Self {
        Self {
            version: 1,
            kem: "x25519-mlkem768".to_string(),
            cipher: "chacha20-poly1305-stream".to_string(),
            active_epoch: 0,
        }
    }
}

impl RepoConfig {
    pub fn to_toml(&self) -> Result<String> {
        toml::to_string_pretty(self).map_err(|e| Error::Serialization(e.to_string()))
    }

    pub fn from_toml(s: &str) -> Result<Self> {
        toml::from_str(s).map_err(|e| Error::Serialization(e.to_string()))
    }
}

/// Per-user post-quantum key envelope committed in `.secret-git/keys/epoch-<N>/<fingerprint>.env`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyEnvelope {
    pub version: u16,
    pub kem: String,
    pub epoch: u32,
    pub recipient_fingerprint: String,
    /// Base64-encoded 1,120-byte `X25519MLKEM768` (X-Wing) ciphertext.
    pub kem_ciphertext: String,
    /// Base64-encoded 12-byte random ChaCha20-Poly1305 nonce.
    pub nonce: String,
    /// Base64-encoded 48-byte wrapped DEK (32B DEK + 16B Poly1305 tag).
    pub wrapped_dek: String,
}

impl KeyEnvelope {
    /// Encapsulate and wrap a `RepoKey` for a recipient's `X25519MLKEM768` public identity.
    pub fn wrap(recipient: &PublicIdentity, repo_key: &RepoKey) -> Result<Self> {
        let (kem_ct, shared_secret) = xwing::encapsulate(recipient.as_bytes())?;
        let wrap_key = Zeroizing::new(blake3::derive_key(
            ENVELOPE_WRAP_CONTEXT,
            shared_secret.as_ref(),
        ));

        let mut nonce_bytes = [0u8; 12];
        getrandom::getrandom(&mut nonce_bytes).map_err(|e| Error::Rng(e.to_string()))?;

        let fingerprint = recipient.fingerprint();
        let aad = envelope_aad(repo_key.epoch, &fingerprint);

        let cipher = ChaCha20Poly1305::new(wrap_key.as_ref().into());
        let wrapped = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: repo_key.as_bytes(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| Error::AuthenticationFailed)?;

        Ok(Self {
            version: 1,
            kem: "x25519-mlkem768".to_string(),
            epoch: repo_key.epoch,
            recipient_fingerprint: fingerprint,
            kem_ciphertext: B64.encode(kem_ct),
            nonce: B64.encode(nonce_bytes),
            wrapped_dek: B64.encode(wrapped),
        })
    }

    /// Decapsulate and unwrap the `RepoKey` using the recipient's `SecretIdentity`.
    pub fn unwrap(&self, identity: &SecretIdentity) -> Result<RepoKey> {
        if self.version != 1 {
            return Err(Error::UnsupportedVersion(self.version));
        }
        let ct_vec = B64
            .decode(&self.kem_ciphertext)
            .map_err(|e| Error::Serialization(format!("invalid kem_ciphertext: {e}")))?;
        let ct: [u8; CIPHERTEXT_LEN] = ct_vec.try_into().map_err(|_| Error::MalformedCiphertext)?;

        let nonce = B64
            .decode(&self.nonce)
            .map_err(|e| Error::Serialization(format!("invalid nonce: {e}")))?;
        if nonce.len() != 12 {
            return Err(Error::MalformedCiphertext);
        }

        let wrapped = B64
            .decode(&self.wrapped_dek)
            .map_err(|e| Error::Serialization(format!("invalid wrapped_dek: {e}")))?;

        let shared_secret = xwing::decapsulate(identity.seed(), &ct)?;
        let wrap_key = Zeroizing::new(blake3::derive_key(
            ENVELOPE_WRAP_CONTEXT,
            shared_secret.as_ref(),
        ));

        let aad = envelope_aad(self.epoch, &self.recipient_fingerprint);
        let cipher = ChaCha20Poly1305::new(wrap_key.as_ref().into());
        let dek_vec = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: wrapped.as_slice(),
                        aad: aad.as_bytes(),
                    },
                )
                .map_err(|_| Error::AuthenticationFailed)?,
        );
        if dek_vec.len() != 32 {
            return Err(Error::MalformedCiphertext);
        }
        let mut dek = [0u8; 32];
        dek.copy_from_slice(&dek_vec);
        Ok(RepoKey::from_bytes(self.epoch, dek))
    }

    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string_pretty(self).map_err(|e| Error::Serialization(e.to_string()))
    }

    pub fn from_json(s: &str) -> Result<Self> {
        serde_json::from_str(s).map_err(|e| Error::Serialization(e.to_string()))
    }
}

fn envelope_aad(epoch: u32, fingerprint: &str) -> String {
    format!("secret-git:v1:x25519-mlkem768:{epoch}:{fingerprint}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_user_envelope_wrap_unwrap_and_isolation() {
        let alice = SecretIdentity::generate().unwrap();
        let bob = SecretIdentity::generate().unwrap();
        let eve = SecretIdentity::generate().unwrap();

        let repo_key = RepoKey::generate(0).unwrap();
        let env_alice = KeyEnvelope::wrap(&alice.public_identity(), &repo_key).unwrap();
        let env_bob = KeyEnvelope::wrap(&bob.public_identity(), &repo_key).unwrap();

        let dec_alice = env_alice.unwrap(&alice).unwrap();
        let dec_bob = env_bob.unwrap(&bob).unwrap();
        assert_eq!(dec_alice.as_bytes(), repo_key.as_bytes());
        assert_eq!(dec_bob.as_bytes(), repo_key.as_bytes());

        // Eve cannot unwrap Alice's envelope
        assert!(matches!(
            env_alice.unwrap(&eve),
            Err(Error::AuthenticationFailed)
        ));
    }
}
