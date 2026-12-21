use crate::error::{Error, Result};

/// 4-byte ASCII magic prefix identifying a `secret-git` encrypted blob.
pub const MAGIC: [u8; 4] = *b"SGIT";

/// Current binary blob format version.
pub const VERSION: u16 = 1;

/// Fixed 28-byte header:
/// - `magic`: 4 bytes (`"SGIT"`)
/// - `version`: 2 bytes BE (`u16`)
/// - `key_epoch`: 4 bytes BE (`u32`)
/// - `flags`: 2 bytes BE (`u16`)
/// - `file_salt`: 16 bytes (deterministic keyed-BLAKE3 content salt)
pub const HEADER_LEN: usize = 28;

/// Plaintext chunk size for STREAM AEAD (64 KiB).
pub const CHUNK_SIZE: usize = 64 * 1024;

/// Poly1305 authentication tag length (16 bytes).
pub const TAG_LEN: usize = 16;

/// Ciphertext chunk size (64 KiB + 16-byte tag).
pub const CIPHERTEXT_CHUNK_SIZE: usize = CHUNK_SIZE + TAG_LEN;

/// Fast check whether a byte slice starts with the `secret-git` magic header.
#[inline]
pub fn is_encrypted(data: &[u8]) -> bool {
    data.len() >= HEADER_LEN && data[..4] == MAGIC
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobHeader {
    pub version: u16,
    pub key_epoch: u32,
    pub flags: u16,
    pub file_salt: [u8; 16],
}

impl BlobHeader {
    pub fn new(key_epoch: u32, flags: u16, file_salt: [u8; 16]) -> Self {
        Self {
            version: VERSION,
            key_epoch,
            flags,
            file_salt,
        }
    }

    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[0..4].copy_from_slice(&MAGIC);
        out[4..6].copy_from_slice(&self.version.to_be_bytes());
        out[6..10].copy_from_slice(&self.key_epoch.to_be_bytes());
        out[10..12].copy_from_slice(&self.flags.to_be_bytes());
        out[12..28].copy_from_slice(&self.file_salt);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < HEADER_LEN || bytes[0..4] != MAGIC {
            return Err(Error::NotEncrypted);
        }
        let version = u16::from_be_bytes([bytes[4], bytes[5]]);
        if version != VERSION {
            return Err(Error::UnsupportedVersion(version));
        }
        let key_epoch = u32::from_be_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]);
        let flags = u16::from_be_bytes([bytes[10], bytes[11]]);
        if flags != 0 {
            return Err(Error::UnsupportedFlags(flags));
        }
        let mut file_salt = [0u8; 16];
        file_salt.copy_from_slice(&bytes[12..28]);
        Ok(Self {
            version,
            key_epoch,
            flags,
            file_salt,
        })
    }
}
