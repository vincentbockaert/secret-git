//! `secret-git-core` — Post-quantum end-to-end encryption core for Git blobs and multi-user key envelopes.
//!
//! This crate intentionally delegates **all** cryptographic primitives to vetted, audited third-party
//! libraries (`libcrux-ml-kem`, `x25519-dalek`, `chacha20poly1305`, `blake3`, `sha3`, `argon2`, `zeroize`)
//! and acts strictly as a thin, auditable wrapper.

pub mod crypto;
pub mod envelope;
pub mod error;
pub mod format;
pub mod identity;
pub mod xwing;

pub use crypto::{decrypt_blob, encrypt_blob, KeyRing, RepoKey};
pub use envelope::{KeyEnvelope, RepoConfig};
pub use error::{Error, Result};
pub use format::{is_encrypted, BlobHeader, CHUNK_SIZE, HEADER_LEN, MAGIC, VERSION};
pub use identity::{EncryptedIdentity, PublicIdentity, SecretIdentity};
