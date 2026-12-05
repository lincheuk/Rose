//! QUIC packet protection and header protection keys derived from Bud secrets.
//!
//! The AEAD and header protection constructions are exactly those of RFC 9001 (nonce = IV
//! XOR packet number, header as associated data, AES-ECB or ChaCha20 header mask); only the
//! key schedule differs.

use crate::crypto::{self, HASH_LEN, TAG_LEN};
use crate::keys::Deployment;
use aes::Aes128;
use aes::cipher::{BlockCipherEncrypt, KeyInit as BlockKeyInit};
use aes_gcm::Aes128Gcm;
use aes_gcm::aead::AeadInOut;
use bytes::BytesMut;
use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use chacha20poly1305::ChaCha20Poly1305;
use quinn::crypto::{CryptoError, HeaderKey, KeyPair, Keys, PacketKey};
use quinn_proto::Side;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use zeroize::Zeroize;

const LABEL_KEY: &[u8] = b"bud key";
const LABEL_IV: &[u8] = b"bud iv";
const LABEL_HP: &[u8] = b"bud hp";
const LABEL_KEY_UPDATE: &[u8] = b"bud ku";
const LABEL_INITIAL_CLIENT: &[u8] = b"bud init c";
const LABEL_INITIAL_SERVER: &[u8] = b"bud init s";

/// Bytes sampled for header protection (RFC 9001 section 5.4.2).
const HP_SAMPLE_LEN: usize = 16;

/// Largest random amount added to the minimum packet size of a single packet.
const PAD_JITTER_MASK: u8 = 0x0f;

/// `sample_size()` reported to quinn for long-header packets and for short-header packets
/// sent to a peer with a zero-length connection id.
///
/// quinn pads every packet to `header_len - pn_len + 4 + sample_size` bytes. A Handshake
/// packet between an 8-byte and a 0-byte connection id has `header_len - pn_len = 17`, and
/// a short header without a connection id has `header_len - pn_len = 1`, so 27 yields the
/// 48 and 32 byte datagram minimums the mask requires.
const PAD_BASE_WIDE: usize = 27;
/// `sample_size()` reported for short-header packets carrying an 8-byte destination
/// connection id (`header_len - pn_len = 9`, so 19 yields the 32 byte minimum).
const PAD_BASE_CID8: usize = 19;

/// AEAD protecting 0-RTT, Handshake and 1-RTT packets, chosen by the client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BudCipher {
    /// AES-128-GCM with AES-ECB header protection.
    Aes128Gcm,
    /// ChaCha20-Poly1305 with ChaCha20 header protection.
    ChaCha20Poly1305,
}

impl BudCipher {
    /// AES-128-GCM when the CPU has instructions for both halves of it, the cipher and
    /// the carry-less multiplication of its authentication tag; ChaCha20-Poly1305
    /// otherwise. With only one of the two in hardware AES-GCM is the slower choice.
    /// These are the features the `aes` and `polyval` crates look for at run time.
    pub fn preferred() -> Self {
        #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
        if std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("pclmulqdq")
            && std::arch::is_x86_feature_detected!("avx")
        {
            return Self::Aes128Gcm;
        }
        #[cfg(target_arch = "aarch64")]
        if std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("pmull")
        {
            return Self::Aes128Gcm;
        }
        Self::ChaCha20Poly1305
    }

    /// Value of the cipher field in the handshake flags.
    pub(crate) fn id(self) -> u16 {
        match self {
            Self::Aes128Gcm => 0,
            Self::ChaCha20Poly1305 => 1,
        }
    }

    pub(crate) fn from_id(id: u16) -> Option<Self> {
        match id {
            0 => Some(Self::Aes128Gcm),
            1 => Some(Self::ChaCha20Poly1305),
            _ => None,
        }
    }
}

enum Aead {
    Aes(Box<Aes128Gcm>),
    ChaCha(Box<ChaCha20Poly1305>),
}

/// Packet protection key for one direction of one packet number space or key phase.
pub(crate) struct BudPacketKey {
    aead: Aead,
    iv: [u8; 12],
}

impl BudPacketKey {
    pub(crate) fn new(cipher: BudCipher, secret: &[u8; HASH_LEN]) -> Self {
        let mut key = crypto::kdf1(secret, &[LABEL_KEY]);
        let iv_full = crypto::kdf1(secret, &[LABEL_IV]);
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_full[..12]);
        let aead = match cipher {
            BudCipher::Aes128Gcm => Aead::Aes(Box::new(
                <Aes128Gcm as aes_gcm::KeyInit>::new_from_slice(&key[..16]).expect("16-byte key"),
            )),
            BudCipher::ChaCha20Poly1305 => Aead::ChaCha(Box::new(
                <ChaCha20Poly1305 as chacha20poly1305::KeyInit>::new_from_slice(&key)
                    .expect("32-byte key"),
            )),
        };
        key.zeroize();
        Self { aead, iv }
    }

    fn nonce(&self, packet: u64) -> [u8; 12] {
        let mut nonce = self.iv;
        for (n, p) in nonce[4..].iter_mut().zip(packet.to_be_bytes()) {
            *n ^= p;
        }
        nonce
    }

    /// Seals `payload` in place and returns the tag.
    pub(crate) fn seal(&self, packet: u64, header: &[u8], payload: &mut [u8]) -> [u8; TAG_LEN] {
        let nonce = self.nonce(packet);
        let tag = match &self.aead {
            Aead::Aes(c) => c.encrypt_inout_detached(&nonce.into(), header, payload.into()),
            Aead::ChaCha(c) => c.encrypt_inout_detached(&nonce.into(), header, payload.into()),
        }
        .expect("QUIC packet within AEAD length limits");
        tag.into()
    }

    /// Opens `payload_and_tag` in place, returning the plaintext length.
    pub(crate) fn open(
        &self,
        packet: u64,
        header: &[u8],
        payload_and_tag: &mut [u8],
    ) -> Result<usize, CryptoError> {
        let plain_len = payload_and_tag
            .len()
            .checked_sub(TAG_LEN)
            .ok_or(CryptoError)?;
        let (payload, tag) = payload_and_tag.split_at_mut(plain_len);
        let nonce = self.nonce(packet);
        let tag: &[u8; TAG_LEN] = (&*tag).try_into().expect("tag length");
        match &self.aead {
            Aead::Aes(c) => {
                c.decrypt_inout_detached(&nonce.into(), header, payload.into(), tag.into())
            }
            Aead::ChaCha(c) => {
                c.decrypt_inout_detached(&nonce.into(), header, payload.into(), tag.into())
            }
        }
        .map_err(|_| CryptoError)?;
        Ok(plain_len)
    }
}

impl PacketKey for BudPacketKey {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        let (header, rest) = buf.split_at_mut(header_len);
        let (payload, tag_out) = rest.split_at_mut(rest.len() - TAG_LEN);
        let tag = self.seal(packet, header, payload);
        tag_out.copy_from_slice(&tag);
    }

    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        let plain_len = self.open(packet, header, payload.as_mut())?;
        payload.truncate(plain_len);
        Ok(())
    }

    fn tag_len(&self) -> usize {
        TAG_LEN
    }

    fn confidentiality_limit(&self) -> u64 {
        match self.aead {
            // RFC 9001 section 6.6.
            Aead::Aes(_) => 1 << 23,
            Aead::ChaCha(_) => 1 << 62,
        }
    }

    fn integrity_limit(&self) -> u64 {
        match self.aead {
            Aead::Aes(_) => 1 << 52,
            Aead::ChaCha(_) => 1 << 36,
        }
    }
}

enum HeaderCipher {
    Aes(Box<Aes128>),
    ChaCha([u8; 32]),
}

impl Drop for HeaderCipher {
    fn drop(&mut self) {
        if let Self::ChaCha(key) = self {
            key.zeroize();
        }
    }
}

/// How large a packet this header key asks quinn to make.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Padding {
    /// Receive side: only the 16 bytes actually sampled are required.
    None,
    /// Send side, long headers and short headers without a destination connection id.
    Wide,
    /// Send side, short headers with an 8-byte destination connection id.
    Cid8,
}

/// Header protection key.
///
/// Besides protecting headers this key controls packet padding: quinn has no minimum
/// packet size setting, but it pads every outgoing packet so that `sample_size()` bytes
/// can be sampled. Send-side keys therefore report a value larger than the 16 bytes
/// really sampled, plus a per-packet random amount, so that every datagram is long enough
/// for the datagram mask and bare acknowledgements do not all share one length.
pub(crate) struct BudHeaderKey {
    cipher: HeaderCipher,
    pad_base: usize,
    /// `sample_size()` for the packet currently being built. Re-rolled after each
    /// `encrypt`, i.e. once per packet, because quinn reads the value both when it sizes
    /// the packet and when it asserts the size just before header protection.
    pad_current: AtomicUsize,
}

impl BudHeaderKey {
    pub(crate) fn new(cipher: BudCipher, secret: &[u8; HASH_LEN], padding: Padding) -> Self {
        let mut hp = crypto::kdf1(secret, &[LABEL_HP]);
        let cipher = match cipher {
            BudCipher::Aes128Gcm => HeaderCipher::Aes(Box::new(
                Aes128::new_from_slice(&hp[..16]).expect("16-byte key"),
            )),
            BudCipher::ChaCha20Poly1305 => HeaderCipher::ChaCha(hp),
        };
        hp.zeroize();
        let pad_base = match padding {
            Padding::None => HP_SAMPLE_LEN,
            Padding::Wide => PAD_BASE_WIDE,
            Padding::Cid8 => PAD_BASE_CID8,
        };
        let jitter = match padding {
            Padding::None => 0,
            _ => usize::from(crypto::random_array::<1>()[0] & PAD_JITTER_MASK),
        };
        Self {
            cipher,
            pad_base,
            pad_current: AtomicUsize::new(pad_base + jitter),
        }
    }

    /// The 16-byte header protection mask for `sample`.
    fn mask(&self, sample: &[u8]) -> [u8; 16] {
        let mut mask = [0u8; 16];
        match &self.cipher {
            HeaderCipher::Aes(aes) => {
                mask.copy_from_slice(&sample[..HP_SAMPLE_LEN]);
                aes.encrypt_block((&mut mask).into());
            }
            HeaderCipher::ChaCha(key) => {
                // RFC 9001 section 5.4.4: counter = sample[0..4] (little endian),
                // nonce = sample[4..16].
                let counter = u32::from_le_bytes([sample[0], sample[1], sample[2], sample[3]]);
                let nonce: &[u8; 12] = sample[4..16].try_into().expect("12-byte nonce");
                let mut cipher = ChaCha20::new(key.into(), nonce.into());
                cipher.seek(u64::from(counter) * 64);
                cipher.apply_keystream(&mut mask);
            }
        }
        mask
    }

    fn apply(&self, pn_offset: usize, packet: &mut [u8], encrypting: bool) -> [u8; 16] {
        let sample_start = pn_offset + 4;
        let mask = self.mask(&packet[sample_start..sample_start + HP_SAMPLE_LEN]);
        let first_mask = if packet[0] & 0x80 != 0 { 0x0f } else { 0x1f };
        let pn_len = if encrypting {
            let len = usize::from(packet[0] & 0x03) + 1;
            packet[0] ^= mask[0] & first_mask;
            len
        } else {
            packet[0] ^= mask[0] & first_mask;
            usize::from(packet[0] & 0x03) + 1
        };
        for (byte, m) in packet[pn_offset..pn_offset + pn_len]
            .iter_mut()
            .zip(&mask[1..])
        {
            *byte ^= m;
        }
        mask
    }
}

impl HeaderKey for BudHeaderKey {
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.apply(pn_offset, packet, false);
    }

    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        let mask = self.apply(pn_offset, packet, true);
        if self.pad_base != HP_SAMPLE_LEN {
            // The last mask byte never touches the packet, so it is free, secret
            // pseudo-random input for the next packet's padding amount.
            let jitter = usize::from(mask[15] & PAD_JITTER_MASK);
            self.pad_current
                .store(self.pad_base + jitter, Ordering::Relaxed);
        }
    }

    fn sample_size(&self) -> usize {
        self.pad_current.load(Ordering::Relaxed)
    }
}

/// Which kind of packets a key set protects, for choosing the send-side padding.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Level {
    /// Long-header packets (Initial, 0-RTT, Handshake).
    Long,
    /// Short-header (1-RTT) packets.
    Short,
}

fn local_padding(side: Side, level: Level) -> Padding {
    match (level, side) {
        // The client addresses the server by an 8-byte connection id.
        (Level::Short, Side::Client) => Padding::Cid8,
        // The server addresses the client by a zero-length connection id.
        (Level::Short, Side::Server) => Padding::Wide,
        (Level::Long, _) => Padding::Wide,
    }
}

/// Builds the full key set for one packet number space.
///
/// `client_secret` protects packets sent by the client, `server_secret` those sent by the
/// server; `side` says which of the two is local.
pub(crate) fn keys(
    cipher: BudCipher,
    side: Side,
    level: Level,
    client_secret: &[u8; HASH_LEN],
    server_secret: &[u8; HASH_LEN],
) -> Keys {
    let (local, remote) = match side {
        Side::Client => (client_secret, server_secret),
        Side::Server => (server_secret, client_secret),
    };
    Keys {
        header: KeyPair {
            local: Box::new(BudHeaderKey::new(cipher, local, local_padding(side, level))),
            remote: Box::new(BudHeaderKey::new(cipher, remote, Padding::None)),
        },
        packet: KeyPair {
            local: Box::new(BudPacketKey::new(cipher, local)),
            remote: Box::new(BudPacketKey::new(cipher, remote)),
        },
    }
}

/// A receive key that records the first packet it authenticates.
struct WitnessKey {
    inner: BudPacketKey,
    seen: Arc<AtomicBool>,
}

impl PacketKey for WitnessKey {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        self.inner.encrypt(packet, buf, header_len);
    }

    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        self.inner.decrypt(packet, header, payload)?;
        self.seen.store(true, Ordering::Release);
        Ok(())
    }

    fn tag_len(&self) -> usize {
        self.inner.tag_len()
    }

    fn confidentiality_limit(&self) -> u64 {
        self.inner.confidentiality_limit()
    }

    fn integrity_limit(&self) -> u64 {
        self.inner.integrity_limit()
    }
}

/// The Handshake-level key set. `seen` is set as soon as one packet from the peer has
/// been authenticated with these keys, which proves that the peer completed the key
/// exchange: nobody else can derive the Handshake secrets.
pub(crate) fn handshake_keys(
    cipher: BudCipher,
    side: Side,
    client_secret: &[u8; HASH_LEN],
    server_secret: &[u8; HASH_LEN],
    seen: Arc<AtomicBool>,
) -> Keys {
    let remote = match side {
        Side::Client => server_secret,
        Side::Server => client_secret,
    };
    let mut keys = keys(cipher, side, Level::Long, client_secret, server_secret);
    keys.packet.remote = Box::new(WitnessKey {
        inner: BudPacketKey::new(cipher, remote),
        seen,
    });
    keys
}

/// Packet keys only, as needed for 1-RTT key updates.
pub(crate) fn packet_keys(
    cipher: BudCipher,
    side: Side,
    client_secret: &[u8; HASH_LEN],
    server_secret: &[u8; HASH_LEN],
) -> KeyPair<Box<dyn PacketKey>> {
    let (local, remote) = match side {
        Side::Client => (client_secret, server_secret),
        Side::Server => (server_secret, client_secret),
    };
    KeyPair {
        local: Box::new(BudPacketKey::new(cipher, local)),
        remote: Box::new(BudPacketKey::new(cipher, remote)),
    }
}

/// The single-direction 0-RTT key pair (client sends, server receives).
pub(crate) fn early_keys(
    cipher: BudCipher,
    side: Side,
    early_secret: &[u8; HASH_LEN],
) -> (Box<dyn HeaderKey>, Box<dyn PacketKey>) {
    let padding = match side {
        Side::Client => Padding::Wide,
        Side::Server => Padding::None,
    };
    (
        Box::new(BudHeaderKey::new(cipher, early_secret, padding)),
        Box::new(BudPacketKey::new(cipher, early_secret)),
    )
}

/// The next generation of a 1-RTT traffic secret.
pub(crate) fn next_secret(secret: &[u8; HASH_LEN]) -> [u8; HASH_LEN] {
    crypto::kdf1(secret, &[LABEL_KEY_UPDATE])
}

/// The cipher of Initial packets, fixed because it is used before any negotiation.
pub(crate) const INITIAL_CIPHER: BudCipher = BudCipher::Aes128Gcm;

/// Client and server Initial secrets for a client-chosen destination connection id.
pub(crate) fn initial_secrets(
    deployment: &Deployment,
    dst_cid: &[u8],
) -> ([u8; HASH_LEN], [u8; HASH_LEN]) {
    let secret = deployment.initial_secret(dst_cid);
    (
        crypto::kdf1(&secret, &[LABEL_INITIAL_CLIENT]),
        crypto::kdf1(&secret, &[LABEL_INITIAL_SERVER]),
    )
}

/// Initial keys for `side`.
pub(crate) fn initial_keys(deployment: &Deployment, dst_cid: &[u8], side: Side) -> Keys {
    let (client, server) = initial_secrets(deployment, dst_cid);
    keys(INITIAL_CIPHER, side, Level::Long, &client, &server)
}

/// Removes header protection from, and decrypts, a client Initial packet held in `packet`
/// (exactly one QUIC packet, starting at its first byte).
///
/// `pn_offset` is the offset of the packet number field. On success returns the range of
/// the decrypted frames within `packet`.
pub(crate) fn open_client_initial(
    deployment: &Deployment,
    dst_cid: &[u8],
    packet: &mut [u8],
    pn_offset: usize,
) -> Option<std::ops::Range<usize>> {
    if packet.len() < pn_offset + 4 + HP_SAMPLE_LEN {
        return None;
    }
    let (client_secret, _) = initial_secrets(deployment, dst_cid);
    let header_key = BudHeaderKey::new(INITIAL_CIPHER, &client_secret, Padding::None);
    header_key.apply(pn_offset, packet, false);
    // Reserved bits must be zero once header protection is removed.
    if packet[0] & 0x0c != 0 {
        return None;
    }
    let pn_len = usize::from(packet[0] & 0x03) + 1;
    let mut number = 0u64;
    for byte in &packet[pn_offset..pn_offset + pn_len] {
        number = (number << 8) | u64::from(*byte);
    }
    let header_len = pn_offset + pn_len;
    let packet_key = BudPacketKey::new(INITIAL_CIPHER, &client_secret);
    let (header, body) = packet.split_at_mut(header_len);
    let plain_len = packet_key.open(number, header, body).ok()?;
    Some(header_len..header_len + plain_len)
}

#[cfg(test)]
#[path = "../tests/unit/packet.rs"]
pub(crate) mod tests;
