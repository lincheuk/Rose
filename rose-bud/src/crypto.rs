//! Symmetric primitives shared by the handshake, the packet protection and the mask:
//! BLAKE2s-256, HMAC-BLAKE2s, the Noise-style HKDF and ChaCha20-Poly1305 sealing.

use blake2::digest::{FixedOutput, Update};
use blake2::{Blake2s256, Digest};
use chacha20poly1305::aead::AeadInOut;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

/// Length of every hash output, chaining key and secret.
pub(crate) const HASH_LEN: usize = 32;
/// Length of an AEAD authentication tag.
pub(crate) const TAG_LEN: usize = 16;

/// BLAKE2s-256 over the concatenation of `parts`.
pub(crate) fn hash(parts: &[&[u8]]) -> [u8; HASH_LEN] {
    let mut h = Blake2s256::new();
    for p in parts {
        Digest::update(&mut h, p);
    }
    h.finalize().into()
}

/// HMAC-BLAKE2s (RFC 2104 construction, 64-byte block) over the concatenation of `parts`.
pub(crate) fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; HASH_LEN] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        key_block[..HASH_LEN].copy_from_slice(&hash(&[key]));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    key_block.zeroize();

    let mut inner = Blake2s256::new();
    Update::update(&mut inner, &ipad);
    for p in parts {
        Update::update(&mut inner, p);
    }
    let mut inner_hash: [u8; HASH_LEN] = inner.finalize_fixed().into();

    let mut outer = Blake2s256::new();
    Update::update(&mut outer, &opad);
    Update::update(&mut outer, &inner_hash);
    ipad.zeroize();
    opad.zeroize();
    inner_hash.zeroize();
    outer.finalize_fixed().into()
}

/// Noise `HKDF(chaining_key, input_key_material, 1)`.
///
/// This is the one key-derivation primitive of the protocol:
/// `temp = HMAC(key, input)`, `out1 = HMAC(temp, 0x01)`.
pub(crate) fn kdf1(key: &[u8; HASH_LEN], input: &[&[u8]]) -> [u8; HASH_LEN] {
    let mut temp = hmac(key, input);
    let out1 = hmac(&temp, &[&[0x01]]);
    temp.zeroize();
    out1
}

/// Noise `HKDF(chaining_key, input_key_material, 2)`.
pub(crate) fn kdf2(key: &[u8; HASH_LEN], input: &[u8]) -> ([u8; HASH_LEN], [u8; HASH_LEN]) {
    let mut temp = hmac(key, &[input]);
    let out1 = hmac(&temp, &[&[0x01]]);
    let out2 = hmac(&temp, &[&out1, &[0x02]]);
    temp.zeroize();
    (out1, out2)
}

/// Noise `HKDF(chaining_key, input_key_material, 3)`.
pub(crate) fn kdf3(
    key: &[u8; HASH_LEN],
    input: &[u8],
) -> ([u8; HASH_LEN], [u8; HASH_LEN], [u8; HASH_LEN]) {
    let mut temp = hmac(key, &[input]);
    let out1 = hmac(&temp, &[&[0x01]]);
    let out2 = hmac(&temp, &[&out1, &[0x02]]);
    let out3 = hmac(&temp, &[&out2, &[0x03]]);
    temp.zeroize();
    (out1, out2, out3)
}

/// Handshake AEAD: ChaCha20-Poly1305 with the all-zero nonce.
///
/// Every handshake AEAD key is used for exactly one message, so the nonce is constant.
/// Returns `plaintext || tag`.
pub(crate) fn seal(key: &[u8; HASH_LEN], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let mut out = Vec::with_capacity(plaintext.len() + TAG_LEN);
    out.extend_from_slice(plaintext);
    let tag = cipher
        .encrypt_inout_detached(&[0u8; 12].into(), aad, out.as_mut_slice().into())
        .expect("ChaCha20-Poly1305 message within length limits");
    out.extend_from_slice(&tag);
    out
}

/// Inverse of [`seal`]. Returns `None` when authentication fails.
pub(crate) fn open(key: &[u8; HASH_LEN], aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    let split = sealed.len().checked_sub(TAG_LEN)?;
    let (ciphertext, tag) = sealed.split_at(split);
    let tag: &[u8; TAG_LEN] = tag.try_into().ok()?;
    let cipher = ChaCha20Poly1305::new(key.into());
    let mut out = ciphertext.to_vec();
    cipher
        .decrypt_inout_detached(
            &[0u8; 12].into(),
            aad,
            out.as_mut_slice().into(),
            tag.into(),
        )
        .ok()?;
    Some(out)
}

/// X25519 Diffie-Hellman. Returns `None` for low-order peer points (all-zero output).
pub(crate) fn dh(secret: &[u8; 32], peer_public: &[u8; 32]) -> Option<[u8; 32]> {
    let sk = StaticSecret::from(*secret);
    let shared = sk.diffie_hellman(&PublicKey::from(*peer_public));
    if !shared.was_contributory() {
        return None;
    }
    Some(shared.to_bytes())
}

/// X25519 public key for `secret`.
pub(crate) fn public_key(secret: &[u8; 32]) -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(*secret)).to_bytes()
}

/// Fills `buf` from the operating system CSPRNG.
///
/// Panics if the OS random source is unavailable: no key may ever be derived from
/// predictable bytes.
pub(crate) fn random(buf: &mut [u8]) {
    getrandom::fill(buf).expect("operating system random source unavailable");
}

/// Returns `N` random bytes.
pub(crate) fn random_array<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    random(&mut out);
    out
}

pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

#[cfg(test)]
#[path = "../tests/unit/crypto.rs"]
mod tests;
