use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("not a secret-git encrypted blob")]
    NotEncrypted,

    #[error("unsupported blob format version: {0}")]
    UnsupportedVersion(u16),

    #[error("unsupported blob flags: 0x{0:04x}")]
    UnsupportedFlags(u16),

    #[error("truncated or malformed ciphertext")]
    MalformedCiphertext,

    #[error("authentication failed (wrong key or tampered data)")]
    AuthenticationFailed,

    #[error("missing repository key for epoch {0}")]
    MissingEpochKey(u32),

    #[error("invalid key material: {0}")]
    InvalidKey(String),

    #[error("key derivation failed: {0}")]
    KeyDerivation(String),

    #[error("random number generation failed: {0}")]
    Rng(String),

    #[error("serialization error: {0}")]
    Serialization(String),
}
