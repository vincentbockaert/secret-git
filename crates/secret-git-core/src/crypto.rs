use crate::error::{Error, Result};
use crate::format::{BlobHeader, CHUNK_SIZE, CIPHERTEXT_CHUNK_SIZE, HEADER_LEN, TAG_LEN};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use std::collections::BTreeMap;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const SALT_KEY_CONTEXT: &str = "secret-git v1 salt-key";
const FILE_KEY_CONTEXT: &str = "secret-git v1 file-key";

/// Symmetric 256-bit Data Encryption Key (DEK) for a specific repository key epoch.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RepoKey {
    pub epoch: u32,
    dek: [u8; 32],
}

impl std::fmt::Debug for RepoKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RepoKey")
            .field("epoch", &self.epoch)
            .field("dek", &"[REDACTED]")
            .finish()
    }
}

impl RepoKey {
    pub fn generate(epoch: u32) -> Result<Self> {
        let mut dek = [0u8; 32];
        getrandom::getrandom(&mut dek).map_err(|e| Error::Rng(e.to_string()))?;
        Ok(Self { epoch, dek })
    }

    pub fn from_bytes(epoch: u32, dek: [u8; 32]) -> Self {
        Self { epoch, dek }
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.dek
    }

    fn derive_file_salt(&self, plaintext: &[u8]) -> [u8; 16] {
        let salt_key = Zeroizing::new(blake3::derive_key(SALT_KEY_CONTEXT, &self.dek));
        let mac = blake3::keyed_hash(&salt_key, plaintext);
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&mac.as_bytes()[..16]);
        salt
    }

    fn derive_file_key(&self, file_salt: &[u8; 16]) -> Zeroizing<[u8; 32]> {
        let mut material = Zeroizing::new([0u8; 48]);
        material[..32].copy_from_slice(&self.dek);
        material[32..].copy_from_slice(file_salt);
        Zeroizing::new(blake3::derive_key(FILE_KEY_CONTEXT, material.as_ref()))
    }
}

/// Collection of epoch keys for a repository, enabling seamless decryption across key rotations.
#[derive(Debug, Default, Clone)]
pub struct KeyRing {
    active_epoch: u32,
    keys: BTreeMap<u32, RepoKey>,
}

impl KeyRing {
    pub fn new(active_key: RepoKey) -> Self {
        let epoch = active_key.epoch;
        let mut keys = BTreeMap::new();
        keys.insert(epoch, active_key);
        Self {
            active_epoch: epoch,
            keys,
        }
    }

    pub fn insert(&mut self, key: RepoKey) {
        if key.epoch >= self.active_epoch || self.keys.is_empty() {
            self.active_epoch = key.epoch;
        }
        self.keys.insert(key.epoch, key);
    }

    pub fn active_key(&self) -> Result<&RepoKey> {
        self.keys
            .get(&self.active_epoch)
            .ok_or(Error::MissingEpochKey(self.active_epoch))
    }

    pub fn get(&self, epoch: u32) -> Result<&RepoKey> {
        self.keys.get(&epoch).ok_or(Error::MissingEpochKey(epoch))
    }

    pub fn epochs(&self) -> Vec<u32> {
        self.keys.keys().copied().collect()
    }
}

#[inline]
fn chunk_nonce(chunk_index: u64, is_final: bool) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[0..8].copy_from_slice(&chunk_index.to_le_bytes());
    nonce[8] = u8::from(is_final);
    nonce
}

/// Deterministically encrypt a Git blob using STREAM ChaCha20-Poly1305 (64 KiB chunks).
///
/// - Identical `(key, plaintext)` yields byte-identical ciphertext (Git idempotency & dedup).
/// - A 1-bit change in plaintext yields a completely independent `file_salt` and `file_key`.
/// - Header bytes are bound as AAD on chunk 0; `chunk_index` and `is_final` prevent reordering/truncation.
pub fn encrypt_blob(key: &RepoKey, plaintext: &[u8]) -> Result<Vec<u8>> {
    let file_salt = key.derive_file_salt(plaintext);
    let header = BlobHeader::new(key.epoch, 0, file_salt);
    let header_bytes = header.to_bytes();

    let file_key = key.derive_file_key(&file_salt);
    let cipher = ChaCha20Poly1305::new(file_key.as_ref().into());

    let num_chunks = if plaintext.is_empty() {
        1
    } else {
        plaintext.len().div_ceil(CHUNK_SIZE)
    };

    let mut out = Vec::with_capacity(HEADER_LEN + plaintext.len() + num_chunks * TAG_LEN);
    out.extend_from_slice(&header_bytes);

    if plaintext.is_empty() {
        let nonce = chunk_nonce(0, true);
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &[],
                    aad: &header_bytes,
                },
            )
            .map_err(|_| Error::AuthenticationFailed)?;
        out.extend_from_slice(&ct);
        return Ok(out);
    }

    for (idx, chunk) in plaintext.chunks(CHUNK_SIZE).enumerate() {
        let is_final = idx + 1 == num_chunks;
        let nonce = chunk_nonce(idx as u64, is_final);
        let aad: &[u8] = if idx == 0 { &header_bytes } else { &[] };
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: chunk, aad })
            .map_err(|_| Error::AuthenticationFailed)?;
        out.extend_from_slice(&ct);
    }

    Ok(out)
}

/// Decrypt and authenticate a `secret-git` blob using the appropriate epoch key from `keyring`.
pub fn decrypt_blob(keyring: &KeyRing, ciphertext: &[u8]) -> Result<Vec<u8>> {
    let header = BlobHeader::from_bytes(ciphertext)?;
    let header_bytes = &ciphertext[..HEADER_LEN];
    let body = &ciphertext[HEADER_LEN..];

    if body.len() < TAG_LEN {
        return Err(Error::MalformedCiphertext);
    }

    let key = keyring.get(header.key_epoch)?;
    let file_key = key.derive_file_key(&header.file_salt);
    let cipher = ChaCha20Poly1305::new(file_key.as_ref().into());

    let num_chunks = body.len().div_ceil(CIPHERTEXT_CHUNK_SIZE);
    let mut out = Vec::with_capacity(body.len().saturating_sub(num_chunks * TAG_LEN));

    for (idx, chunk) in body.chunks(CIPHERTEXT_CHUNK_SIZE).enumerate() {
        if chunk.len() < TAG_LEN {
            return Err(Error::MalformedCiphertext);
        }
        let is_final = idx + 1 == num_chunks;
        let nonce = chunk_nonce(idx as u64, is_final);
        let aad: &[u8] = if idx == 0 { header_bytes } else { &[] };
        let pt = cipher
            .decrypt(Nonce::from_slice(&nonce), Payload { msg: chunk, aad })
            .map_err(|_| Error::AuthenticationFailed)?;
        out.extend_from_slice(&pt);
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_empty_small_boundary_and_multichunk() {
        let key = RepoKey::generate(0).unwrap();
        let ring = KeyRing::new(key.clone());

        let cases: Vec<Vec<u8>> = vec![
            vec![],
            b"a".to_vec(),
            b"fn main() { println!(\"secret\"); }\n".to_vec(),
            vec![0xAB; CHUNK_SIZE],
            vec![0xCD; CHUNK_SIZE + 1],
            vec![0xEF; CHUNK_SIZE * 3 + 123],
        ];

        for pt in cases {
            let ct = encrypt_blob(&key, &pt).unwrap();
            assert!(crate::is_encrypted(&ct));
            let dec = decrypt_blob(&ring, &ct).unwrap();
            assert_eq!(dec, pt);
        }
    }

    #[test]
    fn deterministic_and_avalanche_on_1_bit_flip() {
        let key = RepoKey::generate(0).unwrap();
        let pt1 = b"const SECRET = 'alpha';\n";
        let pt2 = b"const SECRET = 'alphb';\n"; // 1 char changed

        let ct1a = encrypt_blob(&key, pt1).unwrap();
        let ct1b = encrypt_blob(&key, pt1).unwrap();
        let ct2 = encrypt_blob(&key, pt2).unwrap();

        assert_eq!(ct1a, ct1b, "must be deterministic for Git idempotency");
        assert_ne!(&ct1a[12..28], &ct2[12..28], "file_salt must differ");
        assert_ne!(
            &ct1a[HEADER_LEN..],
            &ct2[HEADER_LEN..],
            "ciphertext must differ"
        );
    }

    #[test]
    fn tamper_header_body_truncation_and_wrong_key_fail() {
        let key0 = RepoKey::generate(0).unwrap();
        let key1 = RepoKey::generate(1).unwrap();
        let ring0 = KeyRing::new(key0.clone());
        let ring1 = KeyRing::new(key1);

        let pt = vec![0x55; CHUNK_SIZE * 2 + 10];
        let ct = encrypt_blob(&key0, &pt).unwrap();

        // Wrong key epoch
        assert!(matches!(
            decrypt_blob(&ring1, &ct),
            Err(Error::MissingEpochKey(0))
        ));

        // Tampered header (epoch byte)
        let mut bad_hdr = ct.clone();
        bad_hdr[12] ^= 0x01;
        assert!(matches!(
            decrypt_blob(&ring0, &bad_hdr),
            Err(Error::AuthenticationFailed)
        ));

        // Tampered ciphertext body
        let mut bad_body = ct.clone();
        bad_body[HEADER_LEN + 5] ^= 0x80;
        assert!(matches!(
            decrypt_blob(&ring0, &bad_body),
            Err(Error::AuthenticationFailed)
        ));

        // Truncated final chunk (drop last chunk)
        let truncated = &ct[..HEADER_LEN + CIPHERTEXT_CHUNK_SIZE];
        assert!(matches!(
            decrypt_blob(&ring0, truncated),
            Err(Error::AuthenticationFailed)
        ));
    }
}
