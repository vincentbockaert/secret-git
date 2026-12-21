//! Thin wrapper implementing the IETF CFRG **X-Wing (`X25519MLKEM768`)** hybrid post-quantum KEM
//! strictly by composing three vetted libraries:
//! - `libcrux-ml-kem` (formally verified FIPS 203 ML-KEM-768, shipped in Mozilla Firefox)
//! - `x25519-dalek` (audited X25519 ECDH)
//! - `sha3` (FIPS 202 SHA3-256 / SHAKE256)

use crate::error::{Error, Result};
use libcrux_ml_kem::mlkem768;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Digest, Sha3_256, Shake256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
use zeroize::Zeroizing;

/// Compact private seed length (32 bytes, expanded deterministically via SHAKE256).
pub const SEED_LEN: usize = 32;
/// ML-KEM-768 encapsulation key size (FIPS 203).
pub const MLKEM768_PK_LEN: usize = 1184;
/// X25519 public key size.
pub const X25519_PK_LEN: usize = 32;
/// Combined X-Wing public key size (1,216 bytes).
pub const PUBLIC_KEY_LEN: usize = MLKEM768_PK_LEN + X25519_PK_LEN;

/// ML-KEM-768 ciphertext size (FIPS 203).
pub const MLKEM768_CT_LEN: usize = 1088;
/// Combined X-Wing ciphertext size (1,120 bytes).
pub const CIPHERTEXT_LEN: usize = MLKEM768_CT_LEN + X25519_PK_LEN;

/// Combined shared secret size (32 bytes).
pub const SHARED_SECRET_LEN: usize = 32;

/// Official 6-byte IETF CFRG X-Wing combiner label (`\.//^\`).
const XWING_LABEL: &[u8; 6] = b"\\.//^\\";

fn expand_seed(seed: &[u8; SEED_LEN]) -> (Zeroizing<[u8; 64]>, Zeroizing<[u8; 32]>) {
    let mut xof = Shake256::default();
    xof.update(seed);
    let mut reader = xof.finalize_xof();

    let mut mlkem_rand = Zeroizing::new([0u8; 64]);
    let mut x25519_bytes = Zeroizing::new([0u8; 32]);
    reader.read(mlkem_rand.as_mut());
    reader.read(x25519_bytes.as_mut());
    (mlkem_rand, x25519_bytes)
}

fn combiner(
    ss_m: &[u8; 32],
    ss_x: &[u8; 32],
    ct_x: &[u8; 32],
    pk_x: &[u8; 32],
) -> Zeroizing<[u8; SHARED_SECRET_LEN]> {
    let mut hasher = Sha3_256::new();
    Digest::update(&mut hasher, ss_m);
    Digest::update(&mut hasher, ss_x);
    Digest::update(&mut hasher, ct_x);
    Digest::update(&mut hasher, pk_x);
    Digest::update(&mut hasher, XWING_LABEL);
    let digest = hasher.finalize();
    let mut out = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
    out.copy_from_slice(&digest);
    out
}

/// Derive the 1,216-byte `X25519MLKEM768` public key from a 32-byte private seed.
pub fn public_key_from_seed(seed: &[u8; SEED_LEN]) -> [u8; PUBLIC_KEY_LEN] {
    let (mlkem_rand, x25519_bytes) = expand_seed(seed);
    let kp = mlkem768::generate_key_pair(*mlkem_rand);
    let x_sk = X25519Secret::from(*x25519_bytes);
    let x_pk = X25519PublicKey::from(&x_sk);

    let mut pk = [0u8; PUBLIC_KEY_LEN];
    pk[..MLKEM768_PK_LEN].copy_from_slice(kp.public_key().as_slice());
    pk[MLKEM768_PK_LEN..].copy_from_slice(x_pk.as_bytes());
    pk
}

/// Encapsulate a fresh 32-byte shared secret to a recipient's `X25519MLKEM768` public key.
pub fn encapsulate(
    recipient_pk: &[u8; PUBLIC_KEY_LEN],
) -> Result<([u8; CIPHERTEXT_LEN], Zeroizing<[u8; SHARED_SECRET_LEN]>)> {
    let mut rand_mlkem = Zeroizing::new([0u8; 32]);
    let mut rand_x25519 = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(rand_mlkem.as_mut()).map_err(|e| Error::Rng(e.to_string()))?;
    getrandom::getrandom(rand_x25519.as_mut()).map_err(|e| Error::Rng(e.to_string()))?;

    encapsulate_deterministic(recipient_pk, &rand_mlkem, &rand_x25519)
}

/// Deterministic encapsulation (used by tests & internal encapsulate).
pub fn encapsulate_deterministic(
    recipient_pk: &[u8; PUBLIC_KEY_LEN],
    rand_mlkem: &[u8; 32],
    rand_x25519: &[u8; 32],
) -> Result<([u8; CIPHERTEXT_LEN], Zeroizing<[u8; SHARED_SECRET_LEN]>)> {
    let pk_m_bytes: [u8; MLKEM768_PK_LEN] = recipient_pk[..MLKEM768_PK_LEN]
        .try_into()
        .map_err(|_| Error::InvalidKey("invalid ML-KEM-768 public key length".into()))?;
    let pk_x_bytes: [u8; X25519_PK_LEN] = recipient_pk[MLKEM768_PK_LEN..]
        .try_into()
        .map_err(|_| Error::InvalidKey("invalid X25519 public key length".into()))?;

    let pk_m = mlkem768::MlKem768PublicKey::from(pk_m_bytes);
    if !mlkem768::validate_public_key(&pk_m) {
        return Err(Error::InvalidKey(
            "ML-KEM-768 public key failed FIPS 203 validation".into(),
        ));
    }

    let (ct_m, ss_m) = mlkem768::encapsulate(&pk_m, *rand_mlkem);
    let ss_m_zero = Zeroizing::new(ss_m);

    let ek_x = X25519Secret::from(*rand_x25519);
    let ct_x = X25519PublicKey::from(&ek_x);
    let pk_x = X25519PublicKey::from(pk_x_bytes);
    let ss_x = Zeroizing::new(ek_x.diffie_hellman(&pk_x).to_bytes());

    let ss = combiner(&ss_m_zero, &ss_x, ct_x.as_bytes(), &pk_x_bytes);

    let mut ct = [0u8; CIPHERTEXT_LEN];
    ct[..MLKEM768_CT_LEN].copy_from_slice(ct_m.as_slice());
    ct[MLKEM768_CT_LEN..].copy_from_slice(ct_x.as_bytes());
    Ok((ct, ss))
}

/// Decapsulate a 1,120-byte `X25519MLKEM768` ciphertext using the recipient's 32-byte private seed.
pub fn decapsulate(
    seed: &[u8; SEED_LEN],
    ciphertext: &[u8; CIPHERTEXT_LEN],
) -> Result<Zeroizing<[u8; SHARED_SECRET_LEN]>> {
    let (mlkem_rand, x25519_bytes) = expand_seed(seed);
    let kp = mlkem768::generate_key_pair(*mlkem_rand);

    let ct_m_bytes: [u8; MLKEM768_CT_LEN] = ciphertext[..MLKEM768_CT_LEN]
        .try_into()
        .map_err(|_| Error::MalformedCiphertext)?;
    let ct_x_bytes: [u8; X25519_PK_LEN] = ciphertext[MLKEM768_CT_LEN..]
        .try_into()
        .map_err(|_| Error::MalformedCiphertext)?;

    let ct_m = mlkem768::MlKem768Ciphertext::from(ct_m_bytes);
    let ss_m = Zeroizing::new(mlkem768::decapsulate(kp.private_key(), &ct_m));

    let x_sk = X25519Secret::from(*x25519_bytes);
    let x_pk = X25519PublicKey::from(&x_sk);
    let ct_x = X25519PublicKey::from(ct_x_bytes);
    let ss_x = Zeroizing::new(x_sk.diffie_hellman(&ct_x).to_bytes());

    Ok(combiner(&ss_m, &ss_x, &ct_x_bytes, x_pk.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xwing_roundtrip_matches_shared_secret() {
        let mut seed = [0u8; SEED_LEN];
        seed[0] = 0x42;
        seed[31] = 0x99;

        let pk = public_key_from_seed(&seed);
        let (ct, ss_enc) = encapsulate(&pk).expect("encapsulate");
        let ss_dec = decapsulate(&seed, &ct).expect("decapsulate");
        assert_eq!(*ss_enc, *ss_dec);
    }

    #[test]
    fn xwing_wrong_seed_produces_different_secret() {
        let seed_a = [0x11u8; SEED_LEN];
        let seed_b = [0x22u8; SEED_LEN];

        let pk_a = public_key_from_seed(&seed_a);
        let (ct, ss_enc) = encapsulate(&pk_a).expect("encapsulate");
        let ss_wrong = decapsulate(&seed_b, &ct).expect("decapsulate");
        assert_ne!(*ss_enc, *ss_wrong);
    }
}
