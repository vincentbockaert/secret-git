use crate::error::{Error, Result};
use crate::xwing::{self, PUBLIC_KEY_LEN, SEED_LEN};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const PUB_PREFIX: &str = "sgit-pub-v1:";
const SEC_PREFIX: &str = "sgit-sec-v1:";

/// Argon2id parameters: 64 MiB memory, 3 iterations, 4 lanes (OWASP recommended).
const ARGON2_M_COST: u32 = 64 * 1024;
const ARGON2_T_COST: u32 = 3;
const ARGON2_P_COST: u32 = 4;

/// A user's private post-quantum hybrid identity (32-byte X-Wing seed).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretIdentity {
    seed: [u8; SEED_LEN],
}

impl std::fmt::Debug for SecretIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretIdentity([REDACTED])")
    }
}

impl SecretIdentity {
    /// Generate a fresh random identity using the OS/browser CSPRNG.
    pub fn generate() -> Result<Self> {
        let mut seed = [0u8; SEED_LEN];
        getrandom::getrandom(&mut seed).map_err(|e| Error::Rng(e.to_string()))?;
        Ok(Self { seed })
    }

    pub fn from_seed(seed: [u8; SEED_LEN]) -> Self {
        Self { seed }
    }

    pub fn seed(&self) -> &[u8; SEED_LEN] {
        &self.seed
    }

    /// Derive the corresponding 1,216-byte `X25519MLKEM768` public identity.
    pub fn public_identity(&self) -> PublicIdentity {
        PublicIdentity {
            bytes: xwing::public_key_from_seed(&self.seed),
        }
    }

    pub fn fingerprint(&self) -> String {
        self.public_identity().fingerprint()
    }

    /// Encode the raw 32-byte seed as a prefixed base64 string (for session storage / keychain).
    pub fn to_secret_string(&self) -> Zeroizing<String> {
        Zeroizing::new(format!("{SEC_PREFIX}{}", B64.encode(self.seed)))
    }

    /// Parse a prefixed base64 secret string back into a `SecretIdentity`.
    pub fn from_secret_string(s: &str) -> Result<Self> {
        let trimmed = s.trim();
        let b64 = trimmed
            .strip_prefix(SEC_PREFIX)
            .ok_or_else(|| Error::InvalidKey(format!("expected prefix '{SEC_PREFIX}'")))?;
        let raw = Zeroizing::new(
            B64.decode(b64)
                .map_err(|e| Error::InvalidKey(format!("invalid base64 secret: {e}")))?,
        );
        if raw.len() != SEED_LEN {
            return Err(Error::InvalidKey(format!(
                "expected {SEED_LEN}-byte seed, got {}",
                raw.len()
            )));
        }
        let mut seed = [0u8; SEED_LEN];
        seed.copy_from_slice(&raw);
        Ok(Self { seed })
    }

    /// Encrypt this identity with a passphrase using Argon2id + ChaCha20-Poly1305.
    pub fn encrypt_with_passphrase(&self, passphrase: &str) -> Result<EncryptedIdentity> {
        self.encrypt_with_params(passphrase, ARGON2_M_COST, ARGON2_T_COST, ARGON2_P_COST)
    }

    /// Encrypt with custom Argon2id parameters (useful for fast unit tests).
    pub fn encrypt_with_params(
        &self,
        passphrase: &str,
        m_cost: u32,
        t_cost: u32,
        p_cost: u32,
    ) -> Result<EncryptedIdentity> {
        let mut salt = [0u8; 16];
        let mut nonce_bytes = [0u8; 12];
        getrandom::getrandom(&mut salt).map_err(|e| Error::Rng(e.to_string()))?;
        getrandom::getrandom(&mut nonce_bytes).map_err(|e| Error::Rng(e.to_string()))?;

        let key = derive_passphrase_key(passphrase, &salt, m_cost, t_cost, p_cost)?;
        let cipher = ChaCha20Poly1305::new(key.as_ref().into());
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), self.seed.as_slice())
            .map_err(|_| Error::AuthenticationFailed)?;

        Ok(EncryptedIdentity {
            version: 1,
            kem: "x25519-mlkem768".to_string(),
            fingerprint: self.fingerprint(),
            kdf: "argon2id".to_string(),
            m_cost,
            t_cost,
            p_cost,
            salt: B64.encode(salt),
            nonce: B64.encode(nonce_bytes),
            ciphertext: B64.encode(ciphertext),
        })
    }
}

/// A user's shareable `X25519MLKEM768` public key (1,216 bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct PublicIdentity {
    bytes: [u8; PUBLIC_KEY_LEN],
}

impl std::fmt::Debug for PublicIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublicIdentity")
            .field("fingerprint", &self.fingerprint())
            .finish()
    }
}

impl PublicIdentity {
    pub fn from_bytes(bytes: [u8; PUBLIC_KEY_LEN]) -> Self {
        Self { bytes }
    }

    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.bytes
    }

    /// 16-character lowercase hex BLAKE3 fingerprint uniquely identifying this public key.
    pub fn fingerprint(&self) -> String {
        let hash = blake3::hash(&self.bytes);
        hex::encode(&hash.as_bytes()[..8])
    }

    /// Export as a human-readable `.pub` file string (safe to share or commit).
    pub fn to_public_string(&self) -> String {
        format!(
            "# secret-git X25519MLKEM768 public key\n# fingerprint: {}\n{}{}\n",
            self.fingerprint(),
            PUB_PREFIX,
            B64.encode(self.bytes)
        )
    }

    /// Parse a public key from either a `.pub` file (ignoring `#` comment lines) or a raw `sgit-pub-v1:...` string.
    pub fn from_public_string(input: &str) -> Result<Self> {
        let line = input
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty() && !l.starts_with('#'))
            .ok_or_else(|| Error::InvalidKey("empty public key input".into()))?;

        let b64 = line
            .strip_prefix(PUB_PREFIX)
            .ok_or_else(|| Error::InvalidKey(format!("expected prefix '{PUB_PREFIX}'")))?;
        let raw = B64
            .decode(b64)
            .map_err(|e| Error::InvalidKey(format!("invalid base64 public key: {e}")))?;
        if raw.len() != PUBLIC_KEY_LEN {
            return Err(Error::InvalidKey(format!(
                "expected {PUBLIC_KEY_LEN}-byte public key, got {}",
                raw.len()
            )));
        }
        let mut bytes = [0u8; PUBLIC_KEY_LEN];
        bytes.copy_from_slice(&raw);
        Ok(Self { bytes })
    }
}

/// Passphrase-encrypted identity JSON (shared format between CLI and browser extension).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedIdentity {
    pub version: u16,
    pub kem: String,
    pub fingerprint: String,
    pub kdf: String,
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt: String,
    pub nonce: String,
    pub ciphertext: String,
}

impl EncryptedIdentity {
    pub fn decrypt(&self, passphrase: &str) -> Result<SecretIdentity> {
        if self.version != 1 {
            return Err(Error::UnsupportedVersion(self.version));
        }
        let salt = B64
            .decode(&self.salt)
            .map_err(|e| Error::InvalidKey(format!("invalid salt: {e}")))?;
        let nonce = B64
            .decode(&self.nonce)
            .map_err(|e| Error::InvalidKey(format!("invalid nonce: {e}")))?;
        let ciphertext = B64
            .decode(&self.ciphertext)
            .map_err(|e| Error::InvalidKey(format!("invalid ciphertext: {e}")))?;
        if nonce.len() != 12 {
            return Err(Error::InvalidKey("invalid nonce length".into()));
        }

        let key = derive_passphrase_key(passphrase, &salt, self.m_cost, self.t_cost, self.p_cost)?;
        let cipher = ChaCha20Poly1305::new(key.as_ref().into());
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(Nonce::from_slice(&nonce), ciphertext.as_slice())
                .map_err(|_| Error::AuthenticationFailed)?,
        );
        if plaintext.len() != SEED_LEN {
            return Err(Error::MalformedCiphertext);
        }
        let mut seed = [0u8; SEED_LEN];
        seed.copy_from_slice(&plaintext);
        Ok(SecretIdentity { seed })
    }

    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string_pretty(self).map_err(|e| Error::Serialization(e.to_string()))
    }

    pub fn from_json(s: &str) -> Result<Self> {
        serde_json::from_str(s).map_err(|e| Error::Serialization(e.to_string()))
    }
}

fn derive_passphrase_key(
    passphrase: &str,
    salt: &[u8],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(m_cost, t_cost, p_cost, Some(32))
        .map_err(|e| Error::KeyDerivation(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, key.as_mut())
        .map_err(|e| Error::KeyDerivation(e.to_string()))?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_passphrase_roundtrip() {
        let id = SecretIdentity::generate().unwrap();
        let pub_str = id.public_identity().to_public_string();
        let parsed_pub = PublicIdentity::from_public_string(&pub_str).unwrap();
        assert_eq!(parsed_pub.fingerprint(), id.fingerprint());

        // Fast Argon2id params for unit test speed
        let enc = id.encrypt_with_params("hunter2", 4096, 1, 1).unwrap();
        let json = enc.to_json().unwrap();
        let parsed_enc = EncryptedIdentity::from_json(&json).unwrap();

        let dec = parsed_enc.decrypt("hunter2").unwrap();
        assert_eq!(dec.seed(), id.seed());
        assert!(parsed_enc.decrypt("wrong-pass").is_err());
    }
}
